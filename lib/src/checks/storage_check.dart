import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../models/severity.dart';
import '../util/redact.dart';

/// Flags tokens written to storage that is not encrypted.
class StorageCheck extends Check {
  @override
  String get id => 'SA-STORAGE';

  @override
  List<String> get ruleIds => const <String>[
        'SA-STORAGE-SHARED_PREFS',
        'SA-STORAGE-USER_DEFAULTS',
        'SA-STORAGE-ASYNC_STORAGE',
      ];

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  /// Names that mean the value is a credential.
  static final RegExp sensitiveName = RegExp(
    r'(token|jwt|auth|session|secret|password|passwd|api[_-]?key|apikey|refresh|bearer|credential)',
    caseSensitive: false,
  );

  static final RegExp _sharedPrefsWrite = RegExp(
      r'\b(setString|setStringList|setInt|setDouble|setBool|putString|putStringSet|putInt)\s*\(');
  static final RegExp _userDefaultsWrite =
      RegExp(r'(?:\bset\s*\(|\bsetObject\s*:)');
  static final RegExp _asyncStorageWrite =
      RegExp(r'\bAsyncStorage\s*\.\s*(setItem|multiSet|mergeItem)\s*\(');

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final findings = <Finding>[];
    for (final file in context.withExtension(const <String>[
      'dart',
      'kt',
      'java',
      'swift',
      'm',
      'mm',
      'js',
      'jsx',
      'ts',
      'tsx'
    ])) {
      if (!file.isText) continue;
      final text = file.text;
      final lines = file.lines;
      final isDartPrefs = text.contains('SharedPreferences') ||
          text.contains('shared_preferences');
      final isAndroidPrefs = text.contains('getSharedPreferences') ||
          text.contains('PreferenceManager');
      final isUserDefaults =
          text.contains('UserDefaults') || text.contains('NSUserDefaults');
      final isAsyncStorage = text.contains('AsyncStorage');

      for (var index = 0; index < lines.length; index++) {
        final line = lines[index];
        final window = _window(lines, index, 3);

        if ((isDartPrefs || isAndroidPrefs) &&
            _sharedPrefsWrite.hasMatch(line)) {
          if (sensitiveName.hasMatch(window)) {
            findings.add(_finding(
              ruleId: 'SA-STORAGE-SHARED_PREFS',
              messageKey: 'STORAGE.SHARED_PREFS_TOKEN',
              file: file,
              lineNumber: index + 1,
              window: window,
              store: 'SharedPreferences',
            ));
          }
          continue;
        }

        if (isUserDefaults &&
            _userDefaultsWrite.hasMatch(line) &&
            sensitiveName.hasMatch(window)) {
          findings.add(_finding(
            ruleId: 'SA-STORAGE-USER_DEFAULTS',
            messageKey: 'STORAGE.USER_DEFAULTS_TOKEN',
            file: file,
            lineNumber: index + 1,
            window: window,
            store: 'NSUserDefaults',
          ));
          continue;
        }

        if (isAsyncStorage &&
            _asyncStorageWrite.hasMatch(line) &&
            sensitiveName.hasMatch(window)) {
          findings.add(_finding(
            ruleId: 'SA-STORAGE-ASYNC_STORAGE',
            messageKey: 'STORAGE.ASYNC_STORAGE_TOKEN',
            file: file,
            lineNumber: index + 1,
            window: window,
            store: 'AsyncStorage',
          ));
        }
      }
    }
    return findings;
  }

  Finding _finding({
    required String ruleId,
    required String messageKey,
    required SourceFile file,
    required int lineNumber,
    required String window,
    required String store,
  }) {
    return Finding(
      checkId: id,
      ruleId: ruleId,
      messageKey: messageKey,
      severity: Severity.high,
      masvs: 'MASVS-STORAGE-1',
      file: file.relativePath,
      line: lineNumber,
      params: <String, String>{'key': _keyName(window)},
      evidence: Redact.code(window),
      referenceUrl: 'https://mas.owasp.org/MASVS/05-MASVS-STORAGE/',
    );
  }

  /// The literal or identifier used as the storage key.
  static String _keyName(String window) {
    final literal = RegExp(r'''['"]([^'"\n]{1,64})['"]''').firstMatch(window);
    if (literal != null) return literal.group(1)!;
    final identifier =
        RegExp(r'([A-Za-z_][A-Za-z0-9_]*)\s*,').firstMatch(window);
    if (identifier != null) return identifier.group(1)!;
    return 'unknown';
  }

  static String _window(List<String> lines, int index, int size) {
    final end = index + size > lines.length ? lines.length : index + size;
    return lines.sublist(index, end).join(' ');
  }
}
