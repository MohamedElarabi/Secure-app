import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../models/severity.dart';

/// Flags release builds that skip obfuscation, secrets passed through
/// --dart-define, and release builds that disable minification.
class BuildHygieneCheck extends Check {
  @override
  String get id => 'SA-BUILD';

  @override
  List<String> get ruleIds => const <String>[
        'SA-BUILD-NO_OBFUSCATION',
        'SA-BUILD-DART_DEFINE_SECRET',
        'SA-BUILD-MINIFY_DISABLED',
      ];

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  static final RegExp _flutterBuild =
      RegExp(r'\bflutter\s+build\s+(apk|appbundle|ipa|ios|aar)\b');
  static final RegExp _dartDefine =
      RegExp(r'--dart-define[=\s]+([A-Za-z0-9_]+)=([^\s]+)');
  static final RegExp _secretName = RegExp(
    r'(token|secret|password|passwd|api[_-]?key|apikey|credential|auth|jwt|refresh|private)',
    caseSensitive: false,
  );
  static final RegExp _minifyOff = RegExp(r'minifyEnabled\s*=?\s*false');

  static const Set<String> _scriptExtensions = <String>{
    'yml',
    'yaml',
    'sh',
    'bash',
    'zsh',
    'ps1',
    'bat',
    'cmd',
    'mk',
    'gradle',
    'kts',
  };

  static const Set<String> _scriptBasenames = <String>{
    'Makefile',
    'Fastfile',
    'Jenkinsfile',
    'bitrise.yml',
    'azure-pipelines.yml',
    'build.sh',
    'release.sh',
    'codemagic.yaml',
  };

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final findings = <Finding>[];
    final isFlutter = context.project.type == ProjectType.flutter ||
        context.project.type == ProjectType.unknown &&
            context.files.any((file) => file.basename == 'pubspec.yaml');

    for (final file in context.files) {
      if (!_isBuildScript(file.relativePath, file.extension)) continue;
      if (!file.isText) continue;
      final lines = file.lines;
      for (var index = 0; index < lines.length; index++) {
        final line = lines[index];
        if (isFlutter) {
          final build = _flutterBuild.firstMatch(line);
          if (build != null) {
            final window = _window(lines, index, 3);
            final missingObfuscate = !window.contains('--obfuscate');
            final missingSymbols = !window.contains('--split-debug-info');
            if (missingObfuscate || missingSymbols) {
              findings.add(Finding(
                checkId: id,
                ruleId: 'SA-BUILD-NO_OBFUSCATION',
                messageKey: 'BUILD.NO_OBFUSCATION',
                severity: Severity.medium,
                masvs: 'MASVS-RESILIENCE-3',
                file: file.relativePath,
                line: index + 1,
                params: <String, String>{'command': line.trim()},
                evidence: line.trim(),
                referenceUrl: 'https://docs.flutter.dev/deployment/obfuscate',
              ));
            }
          }
        }

        for (final match in _dartDefine.allMatches(line)) {
          final name = match.group(1)!;
          if (!_secretName.hasMatch(name)) continue;
          findings.add(Finding(
            checkId: id,
            ruleId: 'SA-BUILD-DART_DEFINE_SECRET',
            messageKey: 'BUILD.DART_DEFINE_SECRET',
            severity: Severity.high,
            masvs: 'MASVS-STORAGE-1',
            file: file.relativePath,
            line: index + 1,
            params: <String, String>{'name': name},
            evidence: '--dart-define=$name=<redacted>',
            referenceUrl: 'https://docs.flutter.dev/deployment/environment',
          ));
        }
      }
    }

    for (final file in context.files) {
      if (!file.basename.startsWith('build.gradle')) continue;
      if (!file.relativePath.contains('android/')) continue;
      final lines = file.lines;
      for (var index = 0; index < lines.length; index++) {
        if (!_minifyOff.hasMatch(lines[index])) continue;
        findings.add(Finding(
          checkId: id,
          ruleId: 'SA-BUILD-MINIFY_DISABLED',
          messageKey: 'BUILD.MINIFY_DISABLED',
          severity: Severity.low,
          masvs: 'MASVS-RESILIENCE-3',
          file: file.relativePath,
          line: index + 1,
          evidence: lines[index].trim(),
          referenceUrl: 'https://developer.android.com/build/shrink-code',
        ));
      }
    }

    return findings;
  }

  static bool _isBuildScript(String path, String extension) {
    final name = path.split('/').last;
    if (_scriptBasenames.contains(name)) return true;
    if (path.startsWith('.github/workflows/')) return true;
    return _scriptExtensions.contains(extension);
  }

  static String _window(List<String> lines, int index, int size) {
    final end = index + size > lines.length ? lines.length : index + size;
    return lines.sublist(index, end).join(' ');
  }
}
