import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../models/severity.dart';
import '../util/entropy.dart';
import '../util/redact.dart';

/// One regex based secret rule.
class SecretPattern {
  const SecretPattern({
    required this.ruleId,
    required this.messageKey,
    required this.pattern,
    required this.severity,
    this.valueGroup = 0,
    this.nameGroup,
    this.caseSensitive = true,
  });

  final String ruleId;
  final String messageKey;
  final String pattern;
  final Severity severity;

  /// Capture group holding the secret itself.
  final int valueGroup;

  /// Capture group holding the variable or field name, when the rule has one.
  final int? nameGroup;

  /// Dart regexps have no inline flags, so sensitivity lives on the rule.
  final bool caseSensitive;
}

/// Finds credentials committed in source, config and asset files.
class SecretsCheck extends Check {
  @override
  String get id => 'SA-SECRET';

  @override
  List<String> get ruleIds => const <String>[
        'SA-SECRET-PRIVATE_KEY',
        'SA-SECRET-AWS_ACCESS_KEY',
        'SA-SECRET-GOOGLE_API_KEY',
        'SA-SECRET-STRIPE_SECRET',
        'SA-SECRET-GITHUB_TOKEN',
        'SA-SECRET-SLACK_TOKEN',
        'SA-SECRET-JWT',
        'SA-SECRET-FIREBASE_SERVER_KEY',
        'SA-SECRET-GENERIC_ASSIGNMENT',
        'SA-SECRET-HIGH_ENTROPY',
      ];

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  /// Ordered: the first rule that claims a value wins, so a Stripe key is not
  /// reported twice as a generic assignment.
  static final List<SecretPattern> patterns = <SecretPattern>[
    SecretPattern(
      ruleId: 'SA-SECRET-PRIVATE_KEY',
      messageKey: 'SECRET.PRIVATE_KEY',
      pattern: r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----',
      severity: Severity.critical,
    ),
    SecretPattern(
      ruleId: 'SA-SECRET-AWS_ACCESS_KEY',
      messageKey: 'SECRET.AWS_ACCESS_KEY',
      pattern: r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b',
      severity: Severity.critical,
    ),
    SecretPattern(
      ruleId: 'SA-SECRET-STRIPE_SECRET',
      messageKey: 'SECRET.STRIPE_SECRET',
      pattern: r'\bsk_live_[0-9A-Za-z]{16,}\b',
      severity: Severity.critical,
    ),
    SecretPattern(
      ruleId: 'SA-SECRET-GITHUB_TOKEN',
      messageKey: 'SECRET.GITHUB_TOKEN',
      pattern: r'\bgh[pousr]_[0-9A-Za-z]{30,}\b',
      severity: Severity.critical,
    ),
    SecretPattern(
      ruleId: 'SA-SECRET-SLACK_TOKEN',
      messageKey: 'SECRET.SLACK_TOKEN',
      pattern: r'\bxox[abprs]-[0-9A-Za-z-]{10,}\b',
      severity: Severity.critical,
    ),
    SecretPattern(
      ruleId: 'SA-SECRET-FIREBASE_SERVER_KEY',
      messageKey: 'SECRET.FIREBASE_SERVER_KEY',
      pattern: r'\bAAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{80,}\b',
      severity: Severity.critical,
    ),
    SecretPattern(
      ruleId: 'SA-SECRET-GOOGLE_API_KEY',
      messageKey: 'SECRET.GOOGLE_API_KEY',
      pattern: r'\bAIza[0-9A-Za-z_-]{35}\b',
      severity: Severity.high,
    ),
    SecretPattern(
      ruleId: 'SA-SECRET-JWT',
      messageKey: 'SECRET.JWT',
      pattern:
          r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b',
      severity: Severity.high,
    ),
    SecretPattern(
      ruleId: 'SA-SECRET-GENERIC_ASSIGNMENT',
      messageKey: 'SECRET.GENERIC_ASSIGNMENT',
      pattern:
          r'''([A-Za-z0-9_]*(?:api[_-]?key|apikey|secret|token|client[_-]?secret|password|passwd|pwd|private[_-]?key|access[_-]?key))\b\s*[:=]\s*["']([^"'\n]{8,})["']''',
      severity: Severity.high,
      valueGroup: 2,
      nameGroup: 1,
      caseSensitive: false,
    ),
  ];

  /// Files whose contents are generated, public by design, or full of hashes.
  static const Set<String> skippedBasenames = <String>{
    'pubspec.lock',
    'package-lock.json',
    'yarn.lock',
    'Podfile.lock',
    'google-services.json',
    'GoogleService-Info.plist',
    'package.json',
  };

  static const Set<String> scannedExtensions = <String>{
    'dart',
    'kt',
    'kts',
    'java',
    'swift',
    'm',
    'mm',
    'h',
    'c',
    'cc',
    'cpp',
    'js',
    'jsx',
    'ts',
    'tsx',
    'json',
    'yaml',
    'yml',
    'xml',
    'plist',
    'gradle',
    'properties',
    'txt',
    'html',
    'rb',
    'py',
    'sh',
    'toml',
    'cfg',
    'ini',
    'env',
    'conf',
    'graphql',
    'sql',
    'pbxproj',
    'xcconfig',
    'entitlements',
  };

  /// Words that mean a value is a placeholder rather than a credential.
  static const List<String> placeholderMarkers = <String>[
    'example',
    'your_',
    'your-',
    'yourkey',
    'xxx',
    'placeholder',
    'dummy',
    'changeme',
    'change_me',
    'replace',
    'redacted',
    'todo',
    'sample',
    'fake',
    'notreal',
    'insert_',
    '<',
    '>',
    '{',
    '}',
    '...',
    'lorem',
  ];

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final findings = <Finding>[];
    for (final file in context.files) {
      if (!file.isText) continue;
      if (!_shouldScan(file.basename, file.extension)) continue;
      final lines = file.lines;
      if (lines.isEmpty) continue;
      for (var index = 0; index < lines.length; index++) {
        findings.addAll(
            _scanLine(file, lines[index], index + 1, context.config.allowlist));
      }
    }
    return findings;
  }

  static bool _shouldScan(String basename, String extension) {
    if (skippedBasenames.contains(basename)) return false;
    if (basename.endsWith('.lock')) return false;
    if (basename.startsWith('.env')) return true;
    if (basename == 'Podfile') return false;
    if (extension == 'md' || extension == 'lock') return false;
    return scannedExtensions.contains(extension);
  }

  List<Finding> _scanLine(
      SourceFile file, String line, int lineNumber, List<String> allowlist) {
    if (line.trim().isEmpty) return const <Finding>[];
    final findings = <Finding>[];
    final claimed = <String>{};

    for (final rule in patterns) {
      final regex = RegExp(rule.pattern, caseSensitive: rule.caseSensitive);
      for (final match in regex.allMatches(line)) {
        final value = match.group(rule.valueGroup) ?? '';
        if (value.isEmpty) continue;
        if (_isPlaceholder(value)) continue;
        // A name that merely contains "token" or "password" is not a finding
        // on its own: the value has to look like a credential too.
        if (rule.nameGroup != null) {
          final name = match.group(rule.nameGroup!);
          if (name != null && !_nameAndValueLookLikeASecret(name, value)) {
            continue;
          }
        }
        if (allowlist.contains(value)) continue;
        if (claimed.contains(value)) continue;
        claimed.add(value);
        final params = <String, String>{};
        final nameGroup = rule.nameGroup;
        if (nameGroup != null) {
          final name = match.group(nameGroup);
          if (name != null) params['name'] = name;
        }
        findings.add(Finding(
          checkId: id,
          ruleId: rule.ruleId,
          messageKey: rule.messageKey,
          severity: rule.severity,
          masvs: rule.ruleId == 'SA-SECRET-GOOGLE_API_KEY'
              ? 'MASVS-CODE-4'
              : 'MASVS-STORAGE-1',
          file: file.relativePath,
          line: lineNumber,
          params: params,
          evidence: maskSecret(value),
        ));
      }
    }

    if (findings.isEmpty) {
      findings.addAll(_highEntropy(file, line, lineNumber, allowlist));
    }
    return findings;
  }

  /// Looks for long random strings that no named rule claimed.
  List<Finding> _highEntropy(
      SourceFile file, String line, int lineNumber, List<String> allowlist) {
    final findings = <Finding>[];
    final literals = RegExp(r'''['"]([^'"\n]{24,200})['"]''').allMatches(line);
    for (final literal in literals) {
      final value = literal.group(1) ?? '';
      if (allowlist.contains(value)) continue;
      if (_isPlaceholder(value)) continue;
      if (!looksHighEntropy(value)) continue;
      if (_looksBenign(value)) continue;
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-SECRET-HIGH_ENTROPY',
        messageKey: 'SECRET.HIGH_ENTROPY',
        severity: Severity.medium,
        masvs: 'MASVS-STORAGE-1',
        file: file.relativePath,
        line: lineNumber,
        params: <String, String>{'length': '${value.length}'},
        evidence: maskSecret(value),
      ));
    }
    return findings;
  }

  /// Values that are never a credential, whatever the variable is called: a
  /// resource path, a route, a URL path, an identifier, a format string.
  static bool _looksLikeNonSecretValue(String value) {
    final trimmed = value.trim();
    if (trimmed.isEmpty) return true;
    if (trimmed.startsWith('/')) return true; // a route or an absolute path
    if (trimmed.startsWith('assets/') ||
        trimmed.startsWith('lib/') ||
        trimmed.startsWith('res/')) {
      return true;
    }
    if (trimmed.startsWith('package:') || trimmed.startsWith('dart:')) {
      return true;
    }
    if (trimmed.startsWith('@')) return true; // an Android resource reference
    if (trimmed.contains('/') || trimmed.contains('\\')) {
      return true; // any path or URL
    }
    // A bare identifier: letters, no digits, and something a person named.
    if (RegExp(r'^[A-Za-z_][A-Za-z0-9_]*$').hasMatch(trimmed) &&
        !trimmed.contains(RegExp('[0-9]'))) {
      return true;
    }
    // A file name with an extension.
    if (RegExp(
            r'^[\w-]+\.(png|jpg|jpeg|gif|svg|webp|json|yaml|yml|xml|html|dart|kt|swift|txt|md|csv)$',
            caseSensitive: false)
        .hasMatch(trimmed)) {
      return true;
    }
    // A format string or a sentence.
    if (trimmed.contains(' ') ||
        trimmed.contains('%s') ||
        trimmed.contains('{}')) {
      return true;
    }
    return false;
  }

  /// A screaming snake case name is a constant someone declared, not a key.
  /// For those, only a value that really looks random counts.
  static bool _isConstantName(String name) =>
      RegExp(r'^[A-Z0-9_]{2,}$').hasMatch(name);

  static bool _nameAndValueLookLikeASecret(String name, String value) {
    if (_looksLikeNonSecretValue(value)) return false;
    if (_isConstantName(name)) {
      // Require real entropy from the value itself: the name is not evidence.
      return looksHighEntropy(value, minLength: 16) ||
          RegExp(r'^(sk_live_|gh[pousr]_|xox[abprs]-|AIza|AKIA|ASIA)')
              .hasMatch(value);
    }
    return true;
  }

  /// URLs, paths, base64 images, regexes and prose are noisy, not secrets.
  static bool _looksBenign(String value) {
    // A generated key is base64 or hex shaped: no spaces, no punctuation, and
    // nothing outside the ASCII alphanumeric set.
    if (!RegExp(r'^[A-Za-z0-9+/=_.\-]+$').hasMatch(value)) return true;
    if (value.codeUnits.any((unit) => unit > 127)) return true;
    // Identifiers such as NSExceptionAllowsInsecureHTTPLoads have no digits;
    // generated keys almost always do.
    if (!value.contains(RegExp('[0-9]'))) return true;
    final lower = value.toLowerCase();
    if (lower.contains('://')) return true;
    if (lower.contains('data:image')) return true;
    if (lower.startsWith('ivborw0k')) return true;
    if (lower.contains('/') && !lower.contains('+')) return true;
    if (RegExp(r'^[0-9a-f]{32,128}$').hasMatch(lower)) return true;
    if (RegExp(r'^[0-9a-fA-F-]{36}$').hasMatch(value)) return true;
    return false;
  }

  static bool _isPlaceholder(String value) {
    final lower = value.toLowerCase();
    for (final marker in placeholderMarkers) {
      if (lower.contains(marker)) return true;
    }
    if (value.replaceAll(RegExp(r'[^0-9A-Za-z]'), '').isEmpty) return true;
    return false;
  }
}

/// Convenience for reporters: short, safe evidence for a secret finding.
String secretEvidence(String raw) => Redact.clip(maskSecret(raw), max: 40);
