import 'package:xml/xml.dart';

import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../models/severity.dart';

/// Checks the Android manifest and network security config files.
class AndroidManifestCheck extends Check {
  @override
  String get id => 'SA-ANDROID';

  @override
  List<String> get ruleIds => const <String>[
        'SA-ANDROID-ALLOW_BACKUP',
        'SA-ANDROID-CLEARTEXT',
        'SA-ANDROID-CLEARTEXT_CONFIG',
        'SA-ANDROID-EXPORTED',
        'SA-ANDROID-INTENT_FILTER',
        'SA-ANDROID-DEBUGGABLE',
        'SA-ANDROID-BACKUP_RULES',
      ];

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  static const List<String> _componentTags = <String>[
    'activity',
    'activity-alias',
    'service',
    'receiver',
    'provider',
  ];

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final findings = <Finding>[];
    for (final file in context.basenameIs('AndroidManifest.xml')) {
      findings.addAll(_checkManifest(context, file));
    }
    for (final file in context
        .basenameMatches(RegExp(r'^network_security_config.*\.xml$'))) {
      findings.addAll(_checkNetworkSecurityConfig(file));
    }
    return findings;
  }

  List<Finding> _checkManifest(ScanContext context, SourceFile file) {
    final XmlDocument document;
    try {
      document = XmlDocument.parse(file.text);
    } on XmlException catch (error) {
      context.skip(id, 'skip.parseFailed', params: <String, String>{
        'file': file.relativePath,
        'error': error.message,
      });
      return const <Finding>[];
    }
    final application = document.findAllElements('application').firstOrNull;
    if (application == null) return const <Finding>[];

    final findings = <Finding>[];
    final lines = file.lines;

    final allowBackup = application.getAttribute('android:allowBackup');
    final hasBackupRules =
        application.getAttribute('android:dataExtractionRules') != null ||
            application.getAttribute('android:fullBackupContent') != null;
    if (allowBackup == 'true') {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-ANDROID-ALLOW_BACKUP',
        messageKey: 'ANDROID.ALLOW_BACKUP',
        severity: Severity.medium,
        masvs: 'MASVS-STORAGE-2',
        file: file.relativePath,
        line: _lineOf(lines, 'android:allowBackup'),
        params: <String, String>{'value': 'true'},
        evidence: 'android:allowBackup="true"',
        referenceUrl:
            'https://developer.android.com/guide/topics/manifest/application-element#allowbackup',
      ));
    } else if (allowBackup == null && !hasBackupRules) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-ANDROID-BACKUP_RULES',
        messageKey: 'ANDROID.BACKUP_RULES_MISSING',
        severity: Severity.medium,
        masvs: 'MASVS-STORAGE-2',
        file: file.relativePath,
        line: _lineOf(lines, '<application'),
        evidence: 'no android:allowBackup, no android:dataExtractionRules',
        referenceUrl:
            'https://developer.android.com/guide/topics/data/autobackup',
      ));
    }

    if (application.getAttribute('android:usesCleartextTraffic') == 'true') {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-ANDROID-CLEARTEXT',
        messageKey: 'ANDROID.CLEARTEXT',
        severity: Severity.high,
        masvs: 'MASVS-NETWORK-1',
        file: file.relativePath,
        line: _lineOf(lines, 'android:usesCleartextTraffic'),
        evidence: 'android:usesCleartextTraffic="true"',
        referenceUrl:
            'https://developer.android.com/guide/topics/manifest/application-element#usesCleartextTraffic',
      ));
    }

    if (application.getAttribute('android:debuggable') == 'true') {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-ANDROID-DEBUGGABLE',
        messageKey: 'ANDROID.DEBUGGABLE',
        severity: Severity.high,
        masvs: 'MASVS-RESILIENCE-2',
        file: file.relativePath,
        line: _lineOf(lines, 'android:debuggable'),
        evidence: 'android:debuggable="true"',
        referenceUrl:
            'https://developer.android.com/guide/topics/manifest/application-element#debug',
      ));
    }

    for (final tag in _componentTags) {
      for (final element in application.findAllElements(tag)) {
        final name = element.getAttribute('android:name') ?? '(unnamed)';
        final exported = element.getAttribute('android:exported');
        final permission = element.getAttribute('android:permission');
        final hasIntentFilter =
            element.findElements('intent-filter').isNotEmpty;
        final isLauncher = element.findElements('intent-filter').any((filter) {
          final actions = filter
              .findElements('action')
              .map((action) => action.getAttribute('android:name'))
              .whereType<String>();
          final categories = filter
              .findElements('category')
              .map((category) => category.getAttribute('android:name'))
              .whereType<String>();
          return actions.contains('android.intent.action.MAIN') &&
              categories.contains('android.intent.category.LAUNCHER');
        });
        if (isLauncher) continue;
        final line = _lineOf(lines, 'android:name="$name"');

        if (exported == 'true' && permission == null) {
          findings.add(Finding(
            checkId: id,
            ruleId: 'SA-ANDROID-EXPORTED',
            messageKey: 'ANDROID.EXPORTED_NO_PERMISSION',
            severity: Severity.high,
            masvs: 'MASVS-PLATFORM-1',
            file: file.relativePath,
            line: line,
            params: <String, String>{'component': tag, 'name': name},
            evidence: '<$tag android:name="$name" android:exported="true">',
            referenceUrl:
                'https://developer.android.com/guide/topics/manifest/activity-element#exported',
          ));
          continue;
        }

        if (exported == null && hasIntentFilter) {
          findings.add(Finding(
            checkId: id,
            ruleId: 'SA-ANDROID-INTENT_FILTER',
            messageKey: 'ANDROID.INTENT_FILTER_IMPLICIT',
            severity: Severity.medium,
            masvs: 'MASVS-PLATFORM-1',
            file: file.relativePath,
            line: line,
            params: <String, String>{'component': tag, 'name': name},
            evidence:
                '<$tag android:name="$name"> with an intent-filter and no android:exported',
            referenceUrl:
                'https://developer.android.com/about/versions/12/behavior-changes-12#exported',
          ));
        }
      }
    }

    return findings;
  }

  List<Finding> _checkNetworkSecurityConfig(SourceFile file) {
    final findings = <Finding>[];
    final lines = file.lines;
    for (var index = 0; index < lines.length; index++) {
      final line = lines[index];
      if (!line.contains('cleartextTrafficPermitted="true"')) continue;
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-ANDROID-CLEARTEXT_CONFIG',
        messageKey: 'ANDROID.CLEARTEXT_CONFIG',
        severity: Severity.high,
        masvs: 'MASVS-NETWORK-1',
        file: file.relativePath,
        line: index + 1,
        evidence: line.trim(),
        referenceUrl:
            'https://developer.android.com/privacy-and-security/security-config',
      ));
    }
    return findings;
  }

  static int? _lineOf(List<String> lines, String needle) {
    for (var index = 0; index < lines.length; index++) {
      if (lines[index].contains(needle)) return index + 1;
    }
    return null;
  }
}
