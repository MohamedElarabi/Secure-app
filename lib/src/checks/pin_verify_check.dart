import 'dart:async';

import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../models/protection_status.dart';
import '../models/severity.dart';
import '../pinning/asn1.dart';
import '../pinning/pin_extractor.dart';
import '../pinning/pins.dart';
import '../pinning/tls_probe.dart';

/// Checks the pins a project declares against the certificate chain the server
/// really presents.
///
/// This is the check that catches the failure nobody notices in code review: a
/// pin that was right when it was written and is wrong today, because the
/// certificate rotated underneath it. Every user gets a connection error.
class PinVerifyCheck extends Check {
  PinVerifyCheck({this.probe, this.timeout = const Duration(seconds: 25)});

  /// Injected in tests; the CLI wires [SystemTlsProbe].
  final TlsProbe? probe;

  final Duration timeout;

  @override
  String get id => 'SA-PIN';

  @override
  List<String> get ruleIds =>
      const <String>['SA-PIN-MISMATCH', 'SA-PIN-NOT_CHECKED'];

  static const Map<String, Severity> severities = <String, Severity>{
    'SA-PIN-MISMATCH': Severity.critical,
    'SA-PIN-NOT_CHECKED': Severity.info,
  };

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final probe = this.probe;
    if (context.config.offline || probe == null) {
      // Never fail a scan because the network was not allowed or not there.
      context.skip(id, 'skip.offline');
      return const <Finding>[];
    }

    final extraction = PinExtractor.extract(context.files);
    final findings = <Finding>[];

    final targets = <PinTarget>[...extraction.targets];
    final byKey = <String>{for (final target in targets) target.key};
    for (final entry in context.config.pins.entries) {
      final split = PinExtractor.splitHostPort(entry.key);
      final key = '${split.$1}:${split.$2}';
      if (!byKey.add(key)) continue;
      targets.add(PinTarget(
        host: split.$1,
        port: split.$2,
        pins: entry.value.map((value) => Pin(raw: value)).toList(),
        file: 'secure_app configuration',
        origin: 'config',
      ));
    }

    for (final target in targets) {
      findings.addAll(await _verify(context, probe, target));
    }

    // A <base-config> pin-set applies to every host. Apply it to the hosts the
    // project actually talks to, and say so when there are none to try.
    if (extraction.baseConfigPins.isNotEmpty) {
      final hosts = _hostsInProject(context);
      if (hosts.isEmpty) {
        _inconclusive(
          context,
          extraction.baseConfigFile ?? 'network_security_config.xml',
          extraction.baseConfigLine,
          'pins in <base-config> apply to every host, and no host was found in the project to try them against',
        );
      }
      for (final host in hosts) {
        if (byKey.contains('$host:443')) continue;
        findings.addAll(await _verify(
          context,
          probe,
          PinTarget(
            host: host,
            port: 443,
            pins: extraction.baseConfigPins,
            file: extraction.baseConfigFile ?? 'network_security_config.xml',
            line: extraction.baseConfigLine,
            origin: 'base-config',
          ),
        ));
      }
    }

    // A project can pin in a dozen places. Three lines say everything a reader
    // can act on; the rest are counted, not listed.
    const maxNotes = 3;
    final unverified = extraction.unverified;
    for (var index = 0; index < unverified.length; index++) {
      final entry = unverified[index];
      if (index >= maxNotes) {
        _inconclusive(
          context,
          entry.file,
          null,
          'and ${unverified.length - maxNotes} more pin declaration(s) could not be checked',
        );
        break;
      }
      _inconclusive(context, entry.file, entry.line, entry.reason);
      // Once the user has supplied pins, they already know this value is not
      // readable: the summary line is enough, and a second notice is noise.
      if (context.config.pins.isNotEmpty) continue;
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PIN-NOT_CHECKED',
        messageKey: 'PIN.NOT_CHECKED',
        severity: severities['SA-PIN-NOT_CHECKED']!,
        masvs: 'MASVS-NETWORK-2',
        file: entry.file,
        line: entry.line,
        evidence: entry.reason,
        referenceUrl: 'https://mas.owasp.org/MASVS/05-MASVS-NETWORK/',
      ));
    }

    return findings;
  }

  Future<List<Finding>> _verify(
      ScanContext context, TlsProbe probe, PinTarget target) async {
    final chain = await _fetch(probe, target);
    if (!chain.ok) {
      _inconclusive(
        context,
        target.file,
        target.line,
        '${target.endpoint}: could not be checked, ${chain.error}',
      );
      return const <Finding>[];
    }

    if (!chain.certificates.any(_parses)) {
      _inconclusive(
        context,
        target.file,
        target.line,
        '${target.endpoint}: the certificates the server sent could not be parsed',
      );
      return const <Finding>[];
    }

    final match = _match(target, chain.certificates);
    if (match != null) {
      context.protection(ProtectionStatus(
        area: 'pinning.live',
        detected: true,
        where: target.file,
        evidence: '${target.endpoint}: ${match.description}',
      ));
      return const <Finding>[];
    }

    if (!chain.complete) {
      // Only the leaf was readable, so a pin for an intermediate may still be
      // correct. Say so instead of crying mismatch.
      _inconclusive(
        context,
        target.file,
        target.line,
        '${target.endpoint}: only the leaf certificate was readable, so a pin for an intermediate cannot be ruled out',
      );
      return const <Finding>[];
    }

    final modes = _modesTried(target).map((mode) => mode.label).join(' or ');
    _inconclusive(
      context,
      target.file,
      target.line,
      '${target.endpoint}: no configured pin matches the live chain',
    );
    return <Finding>[
      Finding(
        checkId: id,
        ruleId: 'SA-PIN-MISMATCH',
        messageKey: 'PIN.MISMATCH',
        severity: severities['SA-PIN-MISMATCH']!,
        masvs: 'MASVS-NETWORK-2',
        file: target.file,
        line: target.line,
        evidence:
            '${target.endpoint}: none of ${target.pins.length} configured pin(s) match any certificate the server sent '
            '(${chain.certificates.length} in the chain), compared against $modes',
        referenceUrl: 'https://mas.owasp.org/MASVS/05-MASVS-NETWORK/',
        params: <String, String>{
          'host': target.endpoint,
          'pins': '${target.pins.length}',
          'certificates': '${chain.certificates.length}',
          'mode': modes,
        },
      ),
    ];
  }

  void _inconclusive(
      ScanContext context, String file, int? line, String reason) {
    context.protection(ProtectionStatus(
      area: 'pinning.live',
      detected: false,
      where: file,
      evidence: reason,
    ));
  }

  Future<TlsChain> _fetch(TlsProbe probe, PinTarget target) async {
    try {
      return await probe.fetch(target.host, target.port).timeout(timeout);
    } on TimeoutException {
      return const TlsChain.failed('the TLS handshake timed out');
    } catch (error) {
      return TlsChain.failed('the TLS handshake failed: $error');
    }
  }

  static bool _parses(List<int> der) {
    try {
      certificateSpki(der);
      return true;
    } on DerFormatException {
      return false;
    }
  }

  /// The digest modes a target's pins could be in: what the source implies,
  /// and both when the source does not say.
  static List<PinDigestMode> _modesTried(PinTarget target) {
    final modes = <PinDigestMode>{};
    for (final pin in target.pins) {
      if (pin.mode != PinDigestMode.unknown) modes.add(pin.mode);
    }
    if (modes.isEmpty) {
      return const <PinDigestMode>[
        PinDigestMode.spki,
        PinDigestMode.certificate
      ];
    }
    return modes.toList();
  }

  /// Null when no pin matches; otherwise what matched and in which digest mode.
  static _PinMatch? _match(PinTarget target, List<List<int>> chain) {
    final modes = _modesTried(target);
    for (var index = 0; index < chain.length; index++) {
      final der = chain[index];
      final spki = <String>[];
      try {
        spki.add(spkiSha256Hex(der));
        spki.add(spkiSha256Base64(der).replaceAll(RegExp(r'=+$'), ''));
      } on DerFormatException {
        // No SPKI, so only whole-certificate pins can match this one.
      }
      final whole = <String>[
        certificateSha256Hex(der),
        certificateSha256Base64(der).replaceAll(RegExp(r'=+$'), ''),
      ];

      for (final pin in target.pins) {
        if (pin.value.isEmpty) continue;
        for (final mode in modes) {
          final matched = switch (mode) {
            PinDigestMode.spki => spki.contains(pin.value),
            PinDigestMode.certificate => whole.contains(pin.value),
            PinDigestMode.unknown =>
              spki.contains(pin.value) || whole.contains(pin.value),
          };
          if (!matched) continue;
          final where = index == 0 ? 'leaf' : 'certificate $index of the chain';
          return _PinMatch(
            mode: mode,
            description: 'a pin matches the ${mode.label} of the $where',
          );
        }
      }
    }
    return null;
  }

  /// Hosts the project itself talks to, used to apply a `<base-config>` pin-set.
  static List<String> _hostsInProject(ScanContext context) {
    final hosts = <String>[];
    final url = RegExp(r'''https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})''');
    for (final file in context.files) {
      if (!file.isText) continue;
      if (!const <String>[
        'dart',
        'kt',
        'java',
        'swift',
        'js',
        'ts',
        'xml',
        'json',
        'yaml'
      ].contains(file.extension)) {
        continue;
      }
      for (final match in url.allMatches(file.text)) {
        final host = match.group(1)!.toLowerCase();
        if (host == 'localhost' || host == '127.0.0.1' || host == '10.0.2.2') {
          continue;
        }
        if (host.endsWith('.googleapis.com') ||
            host == 'pub.dev' ||
            host == 'github.com') {
          continue;
        }
        if (hosts.contains(host)) continue;
        hosts.add(host);
        if (hosts.length >= 5) return hosts;
      }
    }
    return hosts;
  }
}

class _PinMatch {
  const _PinMatch({required this.mode, required this.description});

  final PinDigestMode mode;
  final String description;
}
