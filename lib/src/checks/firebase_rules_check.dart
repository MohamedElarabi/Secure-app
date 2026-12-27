import 'dart:convert';

import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../models/severity.dart';

/// Finds Firebase security rules that allow public reads or writes.
class FirebaseRulesCheck extends Check {
  @override
  String get id => 'SA-FIREBASE';

  @override
  List<String> get ruleIds => const <String>[
        'SA-FIREBASE-FIRESTORE_READ',
        'SA-FIREBASE-FIRESTORE_WRITE',
        'SA-FIREBASE-RTDB_READ',
        'SA-FIREBASE-RTDB_WRITE',
      ];

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  /// `allow read, write: if true;` and the older `allow read, write;` form,
  /// which also means allow.
  static final RegExp _allowRule =
      RegExp(r'allow\s+([a-z,\s]+?)\s*(?::\s*if\s+([^;]+))?;');

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final findings = <Finding>[];
    for (final file in context.files) {
      final name = file.basename;
      final isRulesFile = name == 'firestore.rules' ||
          name == 'storage.rules' ||
          name.endsWith('.rules');
      if (isRulesFile) {
        findings.addAll(_checkRulesText(file));
      } else if (name == 'database.rules.json') {
        findings.addAll(_checkDatabaseRules(file));
      }
    }
    return findings;
  }

  List<Finding> _checkRulesText(SourceFile file) {
    final findings = <Finding>[];
    final lines = file.lines;
    for (var index = 0; index < lines.length; index++) {
      final line = lines[index];
      final match = _allowRule.firstMatch(line);
      if (match == null) continue;
      final operations =
          match.group(1)!.split(',').map((value) => value.trim()).toList();
      final condition = match.group(2)?.trim();
      final isOpen = condition == null || condition.toLowerCase() == 'true';
      if (!isOpen) continue;
      final path = _pathAbove(lines, index);

      if (operations.contains('read') || operations.contains('write')) {
        if (operations.contains('write')) {
          findings.add(Finding(
            checkId: id,
            ruleId: 'SA-FIREBASE-FIRESTORE_WRITE',
            messageKey: 'FIREBASE.FIRESTORE_OPEN_WRITE',
            severity: Severity.critical,
            masvs: 'MASVS-AUTH-1',
            file: file.relativePath,
            line: index + 1,
            params: <String, String>{'path': path},
            evidence: line.trim(),
            referenceUrl: 'https://firebase.google.com/docs/rules/basics',
          ));
        }
        if (operations.contains('read')) {
          findings.add(Finding(
            checkId: id,
            ruleId: 'SA-FIREBASE-FIRESTORE_READ',
            messageKey: 'FIREBASE.FIRESTORE_OPEN_READ',
            severity: Severity.high,
            masvs: 'MASVS-STORAGE-2',
            file: file.relativePath,
            line: index + 1,
            params: <String, String>{'path': path},
            evidence: line.trim(),
            referenceUrl: 'https://firebase.google.com/docs/rules/basics',
          ));
        }
      }
    }
    return findings;
  }

  List<Finding> _checkDatabaseRules(SourceFile file) {
    final Object? decoded;
    try {
      decoded = jsonDecode(file.text);
    } catch (_) {
      return const <Finding>[];
    }
    final findings = <Finding>[];
    void walk(Object? node, String path) {
      if (node is! Map) return;
      for (final entry in node.entries) {
        final key = entry.key.toString();
        final value = entry.value;
        final childPath = '$path/$key';
        if ((key == '.read' || key == '.write') && value == true) {
          final isWrite = key == '.write';
          findings.add(Finding(
            checkId: id,
            ruleId:
                isWrite ? 'SA-FIREBASE-RTDB_WRITE' : 'SA-FIREBASE-RTDB_READ',
            messageKey: isWrite
                ? 'FIREBASE.RTDB_OPEN_WRITE'
                : 'FIREBASE.RTDB_OPEN_READ',
            severity: isWrite ? Severity.critical : Severity.high,
            masvs: isWrite ? 'MASVS-AUTH-1' : 'MASVS-STORAGE-2',
            file: file.relativePath,
            line: _lineOf(file.lines, '"$key"'),
            params: <String, String>{'path': path.isEmpty ? '/' : path},
            evidence: '"$key": true',
            referenceUrl: 'https://firebase.google.com/docs/database/security',
          ));
          continue;
        }
        walk(value, childPath);
      }
    }

    walk(decoded, '');
    return findings;
  }

  /// The nearest enclosing match path, for context in the finding.
  static String _pathAbove(List<String> lines, int index) {
    for (var cursor = index; cursor >= 0 && index - cursor < 12; cursor--) {
      final match = RegExp(r'match\s+(/[^\s]*)\s*\{').firstMatch(lines[cursor]);
      if (match != null) return match.group(1)!;
    }
    return '/';
  }

  static int? _lineOf(List<String> lines, String needle) {
    for (var index = 0; index < lines.length; index++) {
      if (lines[index].contains(needle)) return index + 1;
    }
    return null;
  }
}
