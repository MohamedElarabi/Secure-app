import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/data_class.dart';
import '../models/finding.dart';
import '../models/severity.dart';
import '../util/redact.dart';

/// Where a sensitive field was found.
enum DataSink { url, log, analytics, cleartext, localStorage }

/// One data class hit inside a window of source text.
class _DataHit {
  const _DataHit(
      {required this.spec, required this.field, required this.byName});

  final DataClassSpec spec;

  /// The identifier that matched, or the class id for a value-only match.
  final String field;

  final bool byName;
}

/// Flags identity, financial and credential data leaving the device through
/// URLs, logs, analytics, plain HTTP or unencrypted local storage.
///
/// This is a code level check. It reads source and configuration; it never
/// observes real traffic.
class DataExposureCheck extends Check {
  @override
  String get id => 'SA-DATA';

  @override
  List<String> get ruleIds => const <String>[
        'SA-DATA-URL',
        'SA-DATA-LOG',
        'SA-DATA-ANALYTICS',
        'SA-DATA-CLEARTEXT',
        'SA-DATA-CLEARTEXT-ENDPOINT',
        'SA-DATA-LOCAL_STORAGE',
      ];

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  static const Set<String> codeExtensions = <String>{
    'dart',
    'js',
    'jsx',
    'ts',
    'tsx',
    'kt',
    'java',
    'swift',
    'm',
    'mm',
  };

  static final RegExp _urlCall = RegExp(
    r'''(https?://|\bUri\.(?:parse|https|http)\s*\(|\.(?:get|post|put|patch|delete|head)\s*\(|\b(?:fetch|axios\.(?:get|post)|XMLHttpRequest|superagent)\s*\()''',
  );

  static final RegExp _logCall = RegExp(
    r'''\b(print|debugPrint|developer\.log|NSLog|println|console\.(?:log|debug|info|warn|error)|Log\.[dvewi]|Timber\.[dvewi])\s*\(''',
  );

  static final RegExp _analyticsCall = RegExp(
    r'''\b(logEvent|logScreenView|setUserProperty|setUserProperties|setUserId|recordError|recordException|captureMessage|captureException|addBreadcrumb|trackEvent|reportError)\s*\(''',
  );

  static final RegExp _storageCall = RegExp(
    r'''\b(setString|setStringList|putString|putStringSet|AsyncStorage\s*\.\s*setItem|multiSet|setObject|writeAsString|writeAsStringSync)\s*[\(:]''',
  );

  static final RegExp _plainHttp = RegExp(
      r'''http://[A-Za-z0-9][A-Za-z0-9.\-]*(?::[0-9]+)?[^\s'"`)]{0,200}''');

  /// Words that mean a log line is writing a whole payload.
  static final RegExp _payloadWord = RegExp(
    r'(headers?|body|payload|response|request|params|query)',
    caseSensitive: false,
  );

  /// Only flag payload logging in files that actually do HTTP.
  static final RegExp _httpContext =
      RegExp(r'(https?://|Uri\.|http\.|fetch\(|axios)');

  static final RegExp _token = RegExp(r'[A-Za-z_][A-Za-z0-9_]{1,40}');

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final classes = context.config.dataClasses;
    final findings = <Finding>[];
    for (final file in context.withExtension(codeExtensions)) {
      if (!file.isText) continue;
      final lines = file.lines;
      final hasHttp = _httpContext.hasMatch(file.text);
      for (var index = 0; index < lines.length; index++) {
        final line = lines[index];
        if (line.trim().isEmpty) continue;
        final end = _windowEnd(lines, index);
        final window = lines.sublist(index, end).join(' ');
        findings.addAll(
            _checkLine(file, line, window, index + 1, classes, hasHttp));
        index = end - 1;
      }
    }
    return findings;
  }

  List<Finding> _checkLine(
    SourceFile file,
    String line,
    String window,
    int lineNumber,
    List<DataClassSpec> classes,
    bool hasHttp,
  ) {
    final findings = <Finding>[];

    // A plain http:// URL is reported on its own, and at high severity once a
    // sensitive field travels with it.
    final plainHttp = _plainHttp.firstMatch(window)?.group(0);
    if (plainHttp != null) {
      final hits = _hits(window, classes);
      if (hits.isEmpty) {
        findings.add(_finding(
          ruleId: 'SA-DATA-CLEARTEXT-ENDPOINT',
          messageKey: 'DATA.CLEARTEXT_ENDPOINT',
          severity: Severity.medium,
          masvs: 'MASVS-NETWORK-1',
          file: file,
          lineNumber: lineNumber,
          lineText: line,
          params: <String, String>{'url': Redact.clip(plainHttp, max: 80)},
        ));
      } else {
        for (final hit in hits) {
          findings.add(_finding(
            ruleId: 'SA-DATA-CLEARTEXT',
            messageKey: 'DATA.CLEARTEXT_SENSITIVE',
            severity: Severity.high,
            masvs: 'MASVS-NETWORK-1',
            file: file,
            lineNumber: lineNumber,
            lineText: line,
            params: <String, String>{
              'url': Redact.clip(plainHttp, max: 80),
              'field': hit.field,
              'classId': hit.spec.id,
            },
          ));
        }
      }
    }

    if (plainHttp == null && _urlCall.hasMatch(line)) {
      final candidates = _urlCandidates(window);
      for (final hit in _hits(window, classes)) {
        final qualifies = hit.byName
            ? candidates
                .any((candidate) => hit.spec.matchesCandidate(candidate))
            : hit.spec.valuePattern != null;
        if (!qualifies) continue;
        findings.add(_finding(
          ruleId: 'SA-DATA-URL',
          messageKey: 'DATA.SENSITIVE_IN_URL',
          severity: Severity.high,
          masvs: 'MASVS-NETWORK-1',
          file: file,
          lineNumber: lineNumber,
          lineText: line,
          params: <String, String>{'field': hit.field, 'classId': hit.spec.id},
        ));
      }
    }

    final logCall = _logCall.firstMatch(line);
    if (logCall != null) {
      final hits = _hits(window, classes);
      if (hits.isEmpty && hasHttp && _payloadWord.hasMatch(window)) {
        findings.add(_finding(
          ruleId: 'SA-DATA-LOG_PAYLOAD',
          messageKey: 'DATA.LOGGING_PAYLOAD',
          severity: Severity.medium,
          masvs: 'MASVS-STORAGE-2',
          file: file,
          lineNumber: lineNumber,
          lineText: line,
          params: <String, String>{'call': logCall.group(1) ?? 'log'},
        ));
      }
      for (final hit in hits) {
        findings.add(_finding(
          ruleId: 'SA-DATA-LOG',
          messageKey: 'DATA.SENSITIVE_LOGGED',
          severity:
              hit.spec.category == 'identity' ? Severity.medium : Severity.high,
          masvs: 'MASVS-STORAGE-2',
          file: file,
          lineNumber: lineNumber,
          lineText: line,
          params: <String, String>{
            'field': hit.field,
            'classId': hit.spec.id,
            'call': logCall.group(1) ?? 'log',
          },
        ));
      }
    }

    final analyticsCall = _analyticsCall.firstMatch(line);
    if (analyticsCall != null) {
      for (final hit in _hits(window, classes)) {
        findings.add(_finding(
          ruleId: 'SA-DATA-ANALYTICS',
          messageKey: 'DATA.SENSITIVE_ANALYTICS',
          severity:
              hit.spec.category == 'identity' ? Severity.medium : Severity.high,
          masvs: 'MASVS-PRIVACY-1',
          file: file,
          lineNumber: lineNumber,
          lineText: line,
          params: <String, String>{
            'field': hit.field,
            'classId': hit.spec.id,
            'call': analyticsCall.group(1) ?? 'analytics',
          },
        ));
      }
    }

    final storageCall = _storageCall.firstMatch(line);
    if (storageCall != null) {
      final store = _storeName('${file.relativePath} ${file.text}');
      for (final hit in _hits(window, classes)) {
        // Credentials in these stores are SA-STORAGE's job; this sink is for
        // identity and financial data.
        if (hit.spec.category == 'credential') continue;
        findings.add(_finding(
          ruleId: 'SA-DATA-LOCAL_STORAGE',
          messageKey: 'DATA.SENSITIVE_LOCAL_STORAGE',
          severity: Severity.high,
          masvs: 'MASVS-STORAGE-1',
          file: file,
          lineNumber: lineNumber,
          lineText: line,
          params: <String, String>{
            'field': hit.field,
            'classId': hit.spec.id,
            'store': store,
          },
        ));
      }
    }

    return findings;
  }

  Finding _finding({
    required String ruleId,
    required String messageKey,
    required Severity severity,
    required String masvs,
    required SourceFile file,
    required int lineNumber,
    required String lineText,
    required Map<String, String> params,
  }) {
    return Finding(
      checkId: id,
      ruleId: ruleId,
      messageKey: messageKey,
      severity: severity,
      masvs: masvs,
      file: file.relativePath,
      line: lineNumber,
      params: params,
      evidence: Redact.code(lineText),
    );
  }

  /// Value patterns are only trusted for these classes, in this order. One
  /// value hit per line keeps a card number from also being read as a phone
  /// number.
  static const List<String> _valuePriority = <String>[
    'card_pan',
    'iban',
    'imei',
    'national_id',
    'email',
  ];

  /// Identifier and value matches for every configured data class.
  static List<_DataHit> _hits(String text, List<DataClassSpec> classes) {
    final tokens =
        _token.allMatches(text).map((match) => match.group(0)!).toSet();
    final hits = <_DataHit>[];
    final matchedIds = <String>{};
    for (final spec in classes) {
      for (final token in tokens) {
        if (!spec.matchesCandidate(token)) continue;
        hits.add(_DataHit(spec: spec, field: token, byName: true));
        matchedIds.add(spec.id);
        break;
      }
    }
    final ordered = <DataClassSpec>[
      for (final id in _valuePriority)
        ...classes.where((candidate) => candidate.id == id),
      ...classes.where((candidate) =>
          !_valuePriority.contains(candidate.id) &&
          candidate.valuePattern != null),
    ];
    for (final spec in ordered) {
      final id = spec.id;
      if (matchedIds.contains(id)) continue;
      final pattern = spec.valuePattern;
      if (pattern == null) continue;
      final match = RegExp(pattern).firstMatch(text);
      if (match == null) continue;
      if (id == 'card_pan' && !passesLuhn(match.group(0)!)) continue;
      hits.add(_DataHit(spec: spec, field: id, byName: false));
      break;
    }
    return hits;
  }

  /// Field names that end up in the URL: query keys, map keys, path segments
  /// and interpolated variables.
  static Set<String> _urlCandidates(String window) {
    final out = <String>{};
    for (final match
        in RegExp(r'[?&]([A-Za-z0-9_\-]{2,40})=').allMatches(window)) {
      out.add(match.group(1)!);
    }
    final looksLikeQueryMap = window.contains('queryParameters') ||
        window.contains('Uri.https(') ||
        window.contains('Uri.http(');
    if (looksLikeQueryMap) {
      for (final match in RegExp(r'''['"]([A-Za-z0-9_\-]{2,40})['"]\s*:''')
          .allMatches(window)) {
        out.add(match.group(1)!);
      }
    }
    for (final match
        in RegExp(r'\$\{?([A-Za-z_][A-Za-z0-9_]*)').allMatches(window)) {
      out.add(match.group(1)!);
    }
    for (final literal
        in RegExp(r'''['"]([^'"\n]{1,200})['"]''').allMatches(window)) {
      final value = literal.group(1)!;
      if (!value.contains('/')) continue;
      for (final segment in value.split('/')) {
        final cleaned = segment.replaceAll(RegExp(r'[$%{}?&=]'), '').trim();
        if (cleaned.isEmpty) continue;
        out.add(cleaned);
      }
    }
    return out;
  }

  static String _storeName(String window) {
    if (window.contains('SharedPreferences')) return 'SharedPreferences';
    if (window.contains('NSUserDefaults') || window.contains('UserDefaults')) {
      return 'NSUserDefaults';
    }
    if (window.contains('AsyncStorage')) return 'AsyncStorage';
    return 'a plain file';
  }

  /// End of the statement starting at [index], following unbalanced parentheses
  /// so a multi line call is reported once, on the line where it starts.
  /// Braces are ignored on purpose: a class body would swallow the file.
  static int _windowEnd(List<String> lines, int index) {
    var depth = 0;
    var end = index;
    while (end < lines.length && end - index < 8) {
      final text = lines[end];
      for (final unit in text.codeUnits) {
        if (unit == 0x28) depth++;
        if (unit == 0x29) depth--;
      }
      end++;
      if (depth <= 0) break;
    }
    return end <= index ? index + 1 : end;
  }
}
