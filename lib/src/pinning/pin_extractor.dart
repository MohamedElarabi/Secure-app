import 'dart:convert';

import 'package:xml/xml.dart';
import 'package:yaml/yaml.dart';

import '../engine/scan_context.dart';
import '../util/plist.dart';
import 'pins.dart';

/// Reads pin declarations out of every place a mobile project keeps them.
///
/// The list is deliberately broad, because a published checker meets every
/// style: an Android network security config, iOS pinned ATS domains, Dart
/// literals in five shapes, a const list, a map keyed by host, a JSON or YAML
/// or .env config file, and a value that only exists at runtime.
class PinExtractor {
  const PinExtractor._();

  static const Set<String> _configExtensions = <String>{
    'json',
    'yaml',
    'yml',
    'env',
    'properties',
    'toml',
    'conf',
    'ini',
  };

  static PinExtraction extract(List<SourceFile> files) {
    final targets = <PinTarget>[];
    final unverified = <UnverifiedPins>[];
    final baseConfigPins = <Pin>[];
    String? baseFile;
    int? baseLine;

    for (final file in files) {
      if (!file.isText) continue;
      final name = file.basename;
      if (name == 'Info.plist') {
        _ios(file, targets, unverified);
      } else if (file.extension == 'xml' &&
          name.contains('network_security_config')) {
        _android(file, targets, unverified, baseConfigPins, (file, line) {
          baseFile ??= file;
          baseLine ??= line;
        });
      } else if (file.extension == 'dart') {
        _dart(file, targets, unverified);
      } else if (_configExtensions.contains(file.extension) &&
          !_isPackageManifest(name)) {
        _configFile(file, targets, unverified);
      }
    }

    return PinExtraction(
      targets: targets,
      unverified: unverified,
      baseConfigPins: baseConfigPins,
      baseConfigFile: baseFile,
      baseConfigLine: baseLine,
    );
  }

  static bool _isPackageManifest(String name) =>
      name == 'pubspec.yaml' ||
      name == 'pubspec.lock' ||
      name == 'package.json' ||
      name == 'package-lock.json' ||
      name.startsWith('analysis_options');

  // ------------------------------------------------------------- Android

  static void _android(
    SourceFile file,
    List<PinTarget> targets,
    List<UnverifiedPins> unverified,
    List<Pin> basePins,
    void Function(String file, int? line) noteBase,
  ) {
    XmlDocument document;
    try {
      document = XmlDocument.parse(file.text);
    } on XmlException catch (error) {
      unverified.add(UnverifiedPins(
        file: file.relativePath,
        reason:
            'the network security config is not valid XML (${error.message})',
      ));
      return;
    }
    final pinLine = _lineOf(file.lines, '<pin');

    for (final config in document.findAllElements('domain-config')) {
      final domains = config
          .findAllElements('domain')
          .map((element) => element.innerText.trim().toLowerCase())
          .where((value) => value.isNotEmpty)
          .toList();
      final pins = _androidPins(config);
      if (pins.isEmpty) continue;
      if (domains.isEmpty) {
        unverified.add(UnverifiedPins(
          file: file.relativePath,
          line: pinLine,
          reason:
              'a pin-set has no <domain>, so it applies to every host and cannot be checked',
        ));
        continue;
      }
      for (final domain in domains) {
        final split = splitHostPort(domain);
        targets.add(PinTarget(
          host: split.$1,
          port: split.$2,
          pins: pins,
          file: file.relativePath,
          line: pinLine,
        ));
      }
    }

    for (final base in document.findAllElements('base-config')) {
      final pins = _androidPins(base);
      if (pins.isEmpty) continue;
      basePins.addAll(pins);
      noteBase(file.relativePath, _lineOf(file.lines, '<base-config'));
    }
  }

  /// Android pins are SHA-256 of the SPKI by definition of the format.
  static List<Pin> _androidPins(XmlElement element) {
    final pins = <Pin>[];
    for (final pin in element.findAllElements('pin')) {
      final digest = pin.getAttribute('digest')?.toUpperCase();
      final value = pin.innerText.trim();
      if (value.isEmpty) continue;
      if (digest != null && digest != 'SHA-256') continue;
      pins.add(Pin(raw: value, mode: PinDigestMode.spki));
    }
    return pins;
  }

  // ------------------------------------------------------------------ iOS

  static void _ios(SourceFile file, List<PinTarget> targets,
      List<UnverifiedPins> unverified) {
    if (!file.text.contains('<plist')) return;
    XmlDocument document;
    try {
      document = XmlDocument.parse(file.text);
    } on XmlException catch (error) {
      unverified.add(UnverifiedPins(
        file: file.relativePath,
        reason: 'Info.plist is not valid XML (${error.message})',
      ));
      return;
    }
    final root = document.rootElement.childElements
        .where((element) => element.name.local == 'dict');
    if (root.isEmpty) return;
    final parsed = plistValue(root.first);
    if (parsed is! Map) return;
    final ats = parsed['NSAppTransportSecurity'];
    if (ats is! Map) return;
    final pinned = ats['NSPinnedDomains'];
    if (pinned is! Map) return;

    pinned.forEach((key, value) {
      final host = key.toString().toLowerCase();
      if (value is! Map) {
        unverified.add(UnverifiedPins(
          file: file.relativePath,
          reason: 'the pinned domain $host is not a dictionary',
        ));
        return;
      }
      final pins = <Pin>[];
      for (final listKey in const <String>[
        'NSPinnedCAIdentities',
        'NSPinnedLeafIdentities'
      ]) {
        final identities = value[listKey];
        if (identities is! List) continue;
        for (final identity in identities) {
          if (identity is! Map) continue;
          final pin = identity['SPKI-SHA256-BASE64'];
          if (pin is String && pin.trim().isNotEmpty) {
            pins.add(Pin(raw: pin.trim(), mode: PinDigestMode.spki));
          }
        }
      }
      if (pins.isEmpty) {
        unverified.add(UnverifiedPins(
          file: file.relativePath,
          reason: 'the pinned domain $host lists no SPKI-SHA256-BASE64 pin',
        ));
        return;
      }
      final split = splitHostPort(host);
      targets.add(PinTarget(
        host: split.$1,
        port: split.$2,
        pins: pins,
        file: file.relativePath,
        line: _lineOf(file.lines, host),
      ));
    });
  }

  // ----------------------------------------------------------------- Dart

  /// A real pinning API. A bare identifier called `pin` is a passcode.
  static final RegExp _pinningApi = RegExp(
    r'(CertificatePinner|setTrustedCertificates|HttpCertificatePinning\s*\.\s*\w+|TrustKit\s*\.\s*\w+|ServerTrustPolicy|SecTrustEvaluate|NSPinnedDomains)',
  );

  /// A key or identifier that can only mean a certificate pin.
  static final RegExp _pinKeyName = RegExp(
    r'(fingerprint|fingerPrint|cert_?pin|certificatePins|spki|pin_?sha|pinnedCertificate|pinnedCertificates)',
    caseSensitive: false,
  );

  /// A literal that is fingerprint shaped: `sha256/…`, 64 hex with optional
  /// colons or spaces, 40 hex (SHA-1 pins), or a 44 character base64 digest.
  static final RegExp _fingerprintLiteral = RegExp(
    r'''(sha256/[A-Za-z0-9+/=]{20,}|sha1/[A-Za-z0-9+/=]{20,}|'''
    r'''['"](?:[0-9a-fA-F]{2}[:\ ]){19,31}[0-9a-fA-F]{2}['"]|'''
    r'''['"][0-9a-fA-F]{40}['"]|['"][0-9a-fA-F]{64}['"]|['"][A-Za-z0-9+/]{43}=['"])''',
  );

  /// Files that talk about transport security, needed before a loose `pins`
  /// key is read as certificate pinning.
  static final RegExp _tlsContext =
      RegExp(r'(tls|ssl|certificate|x509|https|pin)', caseSensitive: false);

  static final RegExp _sha256PrefixPin =
      RegExp(r'''sha256/[A-Za-z0-9+/=]{20,}''');
  static final RegExp _hexPin = RegExp(
    r'''['"]((?:[0-9a-fA-F]{2}[:\ ]){31}[0-9a-fA-F]{2}|[0-9a-fA-F]{64})['"]''',
  );
  static final RegExp _base64Pin = RegExp(
    r'''['"][A-Za-z0-9+/]{43}=?['"]''',
  );
  static final RegExp _hostKey = RegExp(
    r'''['"]([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+)(?::(\d+))?['"]\s*:''',
    caseSensitive: false,
  );
  static final RegExp _urlHost = RegExp(r'''https?://([A-Za-z0-9.-]+)''');
  static final RegExp _fromEnvironment = RegExp(
    r'''String\.fromEnvironment\(\s*['"]([^'"]+)['"](?:\s*,\s*defaultValue\s*:\s*['"]([^'"]*)['"])?''',
  );

  static void _dart(SourceFile file, List<PinTarget> targets,
      List<UnverifiedPins> unverified) {
    final text = file.text;
    final hasPinningApi = _pinningApi.hasMatch(text);
    final hasPinKey = _pinKeyName.hasMatch(text);
    final mode = _detectMode(text);
    final pins = <Pin>[];

    for (final match in _sha256PrefixPin.allMatches(text)) {
      // The sha256/ form is OkHttp's SPKI convention.
      pins.add(Pin(
          raw: match.group(0)!,
          mode: mode == PinDigestMode.unknown ? PinDigestMode.spki : mode));
    }

    // Everything else has to sit in a file that pins something: a bare
    // identifier called pin is a passcode, not a certificate.
    if (hasPinningApi || hasPinKey) {
      for (final match in _hexPin.allMatches(text)) {
        pins.add(Pin(raw: match.group(1)!, mode: mode));
      }
      for (final match in _base64Pin.allMatches(text)) {
        final raw = match.group(0)!.replaceAll(RegExp(r'''^['"]|['"]$'''), '');
        if (looksLikePin(raw)) pins.add(Pin(raw: raw, mode: mode));
      }
      for (final match in _fromEnvironment.allMatches(text)) {
        final fallback = match.group(2);
        if (fallback != null && looksLikePin(fallback)) {
          pins.add(Pin(raw: fallback, mode: mode));
        }
      }
    }

    if (pins.isNotEmpty) {
      final unique = <String>{};
      final deduped = pins.where((pin) => unique.add(pin.value)).toList();
      final hosts = _hostsForKeyedPins(text);
      if (hosts.isNotEmpty) {
        for (final host in hosts) {
          final split = splitHostPort(host);
          targets.add(PinTarget(
            host: split.$1,
            port: split.$2,
            pins: deduped,
            file: file.relativePath,
            line: _lineOf(file.lines, host),
          ));
        }
        return;
      }
      final urls = _urlHosts(text);
      if (urls.length == 1) {
        final split = splitHostPort(urls.first);
        targets.add(PinTarget(
          host: split.$1,
          port: split.$2,
          pins: deduped,
          file: file.relativePath,
          line: _lineOf(file.lines, 'sha256/') ??
              _lineOf(file.lines, deduped.first.value),
        ));
        return;
      }
      unverified.add(UnverifiedPins(
        file: file.relativePath,
        line: _lineOf(file.lines, deduped.first.raw),
        reason: urls.isEmpty
            ? 'pins are written in Dart but no host is written next to them'
            : 'pins are written in Dart next to ${urls.length} hosts, so which pin belongs to which host is ambiguous',
      ));
      return;
    }

    if (!hasPinningApi) return;

    // A real pinning API is called with something that is not a literal: a
    // runtime config object, a remote config, a secret store.
    final usage = _runtimePinLine(file);
    if (usage != null) {
      unverified.add(UnverifiedPins(
        file: file.relativePath,
        line: usage.$1,
        reason:
            'the pin value is resolved at runtime (${usage.$2}), so there is nothing to read statically; '
            'pass --pin host=HEX[,HEX] to check it',
      ));
      return;
    }
    unverified.add(UnverifiedPins(
      file: file.relativePath,
      reason: 'pinning is used here but no pin value could be read',
    ));
  }

  /// Which digest the code computes, read from the hashing call it makes.
  static PinDigestMode _detectMode(String text) {
    final modes = <PinDigestMode>{};
    for (final match in RegExp(r'sha256\s*\.\s*(?:convert|hash)\s*\(([^()]*)\)')
        .allMatches(text)) {
      final argument = match.group(1)!.toLowerCase();
      if (argument.contains('spki') ||
          argument.contains('subjectpublickeyinfo') ||
          argument.contains('publickey')) {
        modes.add(PinDigestMode.spki);
      } else if (argument.contains('der') ||
          argument.contains('pem') ||
          argument.contains('cert') ||
          argument.contains('raw')) {
        modes.add(PinDigestMode.certificate);
      }
    }
    if (modes.length == 1) return modes.first;
    return PinDigestMode.unknown;
  }

  /// Hosts that appear as map keys, as in `{'api.demo.test': ['sha256/…']}`.
  static List<String> _hostsForKeyedPins(String text) {
    final hosts = <String>[];
    for (final match in _hostKey.allMatches(text)) {
      final host = match.group(1)!.toLowerCase();
      if (_isNoiseHost(host)) continue;
      if (!hosts.contains(host)) hosts.add(host);
    }
    return hosts;
  }

  static List<String> _urlHosts(String text) => _urlHost
      .allMatches(text)
      .map((match) => match.group(1)!.toLowerCase())
      .where((host) => !_isNoiseHost(host))
      .toSet()
      .toList();

  static bool _isNoiseHost(String host) {
    if (host == 'localhost' || host == '127.0.0.1' || host == '10.0.2.2') {
      return true;
    }
    if (!host.contains('.')) return true;
    const noise = <String>[
      'pub.dev',
      'github.com',
      'flutter.dev',
      'google.com',
      'apple.com',
      'w3.org',
      'schemas.android.com',
      'json-schema.org',
      'dart.dev',
      'yaml.org',
      'example.com',
    ];
    return noise.contains(host);
  }

  /// The line that holds a pin value the scanner cannot see, and the
  /// expression it reads from.
  ///
  /// Only a real pinning API counts. `validPin`, `event.pin` and a six digit
  /// passcode are not certificate pins and must never reach this.
  static (int, String)? _runtimePinLine(SourceFile file) {
    final text = file.text;
    final pinish = RegExp(r'(pin|fingerprint|spki|cert)', caseSensitive: false);
    for (final match in _pinningApi.allMatches(text)) {
      final window = text.substring(match.start,
          match.start + 240 > text.length ? text.length : match.start + 240);
      if (_fingerprintLiteral.hasMatch(window)) continue;
      if (!pinish.hasMatch(window)) continue;
      final line = '\n'.allMatches(text.substring(0, match.start)).length + 1;
      final lineText =
          file.lines.length >= line ? file.lines[line - 1].trim() : '';
      final expression =
          lineText.length > 120 ? '${lineText.substring(0, 119)}…' : lineText;
      return (line, expression);
    }
    return null;
  }

  // -------------------------------------------------------- config files

  static void _configFile(SourceFile file, List<PinTarget> targets,
      List<UnverifiedPins> unverified) {
    final text = file.text;
    if (text.length > 512 * 1024) return;
    // A key called `pin` is a passcode unless the file also talks about TLS or
    // certificates, and a key named fingerprint/cert_pin/spki/pin_sha is always
    // a certificate pin.
    final hasPinKey = _pinKeyName.hasMatch(text);
    final hasLoosePinKey =
        RegExp(r'\bpins?\b', caseSensitive: false).hasMatch(text) &&
            _tlsContext.hasMatch(text);
    if (!hasPinKey && !hasLoosePinKey) return;

    final extension = file.extension;
    if (extension == 'json' ||
        extension == 'yaml' ||
        extension == 'yml' ||
        extension == 'toml') {
      Object? parsed;
      try {
        parsed = extension == 'json' ? jsonDecode(text) : loadYaml(text);
      } catch (_) {
        parsed = null;
      }
      if (parsed != null) {
        final found = _walkConfig(parsed, text);
        for (final entry in found.entries) {
          final split = splitHostPort(entry.key);
          targets.add(PinTarget(
            host: split.$1,
            port: split.$2,
            pins: entry.value,
            file: file.relativePath,
            line: _lineOf(file.lines, entry.value.first.raw),
          ));
        }
        if (found.isNotEmpty) return;
      }
    }

    // .env, .properties, .ini and anything the parsers above could not read:
    // KEY=VALUE lines where the key says pin.
    final keyPattern = RegExp(
      r'''^\s*([A-Za-z0-9_.-]*(?:fingerprint|cert_?pin|spki|pin_?sha|pinned)[A-Za-z0-9_.-]*)\s*[:=]\s*(.+)$''',
      caseSensitive: false,
      multiLine: true,
    );
    final values = <Pin>[];
    for (final match in keyPattern.allMatches(text)) {
      final value =
          match.group(2)!.trim().replaceAll(RegExp(r'''^["']|["']$'''), '');
      if (!looksLikePin(value)) continue;
      values.add(Pin(raw: value, mode: PinDigestMode.unknown));
    }
    if (values.isEmpty) return;

    final host = _hostFromConfig(text);
    if (host == null) {
      unverified.add(UnverifiedPins(
        file: file.relativePath,
        line: _lineOf(file.lines, values.first.raw),
        reason: 'pins are configured here but no host is named in the file',
      ));
      return;
    }
    final split = splitHostPort(host);
    targets.add(PinTarget(
      host: split.$1,
      port: split.$2,
      pins: values,
      file: file.relativePath,
      line: _lineOf(file.lines, values.first.raw),
    ));
  }

  /// Walks a decoded JSON or YAML document and collects pin values, keyed by
  /// the host they belong to.
  static Map<String, List<Pin>> _walkConfig(Object? node, String text) {
    final found = <String, List<Pin>>{};

    void collect(Object? value, String? host, String key) {
      final keySaysPin = _pinKeyName.hasMatch(key) ||
          (RegExp(r'^pins?$', caseSensitive: false).hasMatch(key) &&
              _tlsContext.hasMatch(text));
      if (value is String) {
        if (keySaysPin && looksLikePin(value)) {
          final resolved = host ?? _hostFromValue(value, text);
          if (resolved != null) {
            found.putIfAbsent(resolved, () => <Pin>[]).add(Pin(raw: value));
          }
        }
        return;
      }
      if (value is List) {
        if (keySaysPin) {
          final pins = value
              .whereType<String>()
              .where(looksLikePin)
              .map((pin) => Pin(raw: pin))
              .toList();
          if (pins.isNotEmpty) {
            final resolved = host ?? _hostFromValue(text, text);
            if (resolved != null) {
              found.putIfAbsent(resolved, () => <Pin>[]).addAll(pins);
            }
          }
          return;
        }
        for (final item in value) {
          collect(item, host, key);
        }
        return;
      }
      if (value is Map) {
        final keys = value.keys.map((item) => item.toString()).toList();
        final hostKey = keys.firstWhere(
          (item) => _looksLikeHost(item),
          orElse: () => '',
        );
        final namedHost = keys.firstWhere(
          (item) => const <String>[
            'host',
            'domain',
            'url',
            'baseurl',
            'base_url',
            'api'
          ].contains(item.toLowerCase()),
          orElse: () => '',
        );
        String? nextHost = host;
        if (hostKey.isNotEmpty) {
          nextHost = hostKey;
        } else if (namedHost.isNotEmpty) {
          final named = value[namedHost];
          if (named is String) nextHost = _hostFromValue(named, text);
        }
        for (final entry in value.entries) {
          collect(entry.value, nextHost, entry.key.toString());
        }
      }
    }

    collect(node, null, '');
    return found;
  }

  static bool _looksLikeHost(String value) {
    final lower = value.toLowerCase();
    if (_isNoiseHost(lower)) return false;
    return RegExp(r'^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9-]+)+$')
            .hasMatch(lower) ||
        RegExp(r'^[a-z0-9.-]+:\d+$').hasMatch(lower);
  }

  static String? _hostFromValue(String value, String text) {
    final url = _urlHost.firstMatch(value);
    if (url != null) {
      final host = url.group(1)!.toLowerCase();
      if (!_isNoiseHost(host)) return host;
    }
    if (_looksLikeHost(value)) return value.toLowerCase();
    return _hostFromConfig(text);
  }

  static String? _hostFromConfig(String text) {
    for (final match in _urlHost.allMatches(text)) {
      final host = match.group(1)!.toLowerCase();
      if (!_isNoiseHost(host)) return host;
    }
    final hostKey = RegExp(
      r'''^\s*[A-Za-z0-9_.-]*(?:host|domain|baseurl|base_url|api)[A-Za-z0-9_.-]*\s*[:=]\s*["']?([A-Za-z0-9.-]+\.[A-Za-z]{2,})(?::(\d+))?''',
      caseSensitive: false,
      multiLine: true,
    ).firstMatch(text);
    if (hostKey == null) return null;
    final host = hostKey.group(1)!.toLowerCase();
    if (_isNoiseHost(host)) return null;
    final port = hostKey.group(2);
    return port == null ? host : '$host:$port';
  }

  static (String, int) splitHostPort(String value) {
    final index = value.lastIndexOf(':');
    if (index <= 0) return (value, 443);
    final port = int.tryParse(value.substring(index + 1));
    if (port == null) return (value, 443);
    return (value.substring(0, index), port);
  }

  static int? _lineOf(List<String> lines, String needle) {
    for (var index = 0; index < lines.length; index++) {
      if (lines[index].contains(needle)) return index + 1;
    }
    return null;
  }
}
