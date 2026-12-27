import 'dart:io';

import 'package:path/path.dart' as p;

import '../config/config.dart';
import '../engine/scan_context.dart';
import '../engine/scanner.dart';
import '../models/finding.dart';
import '../models/scan_result.dart';
import 'fix_action.dart';
import 'fixers.dart';

/// Builds a fix plan from a real scan.
///
/// The plan is built from scan findings on purpose: disabled checks, active
/// mutes and ignored paths are already applied by the engine, so `fix` can
/// never touch something the config told the scanner to stay away from.
class FixEngine {
  FixEngine({required this.config, List<Fixer>? fixers})
      : fixers = fixers ?? defaultFixers();

  final Config config;
  final List<Fixer> fixers;

  Future<FixPlan> plan(
    ScanContext context, {
    String? onlyRule,
    String? onlyCategory,
  }) async {
    final result = await ScanEngine(config: config).scan(context);
    return planFromResult(context, result,
        onlyRule: onlyRule, onlyCategory: onlyCategory);
  }

  /// Synchronous core, so tests can hand in a fixed scan result.
  FixPlan planFromResult(
    ScanContext context,
    ScanResult result, {
    String? onlyRule,
    String? onlyCategory,
  }) {
    final filesByPath = <String, SourceFile>{
      for (final file in context.files) file.relativePath: file,
    };
    final fixerContext =
        FixerContext(rootPath: context.rootPath, files: filesByPath);

    final entries = <FixEntry>[];
    final skippedFiles = <SkippedFile>[];
    final warnings = <String>[];

    for (final finding in result.findings) {
      if (onlyRule != null && finding.ruleId != onlyRule) continue;
      if (onlyCategory != null && finding.checkId != onlyCategory) continue;

      final entry = _propose(finding, fixerContext);
      if (entry.status == FixStatus.manual &&
          (entry.reasonKey == 'fix.reason.unparsable' ||
              entry.reasonKey == 'fix.reason.editInvalid')) {
        skippedFiles.add(SkippedFile(
          path: finding.file ?? '',
          reasonKey: entry.reasonKey,
          params: entry.params,
        ));
      }
      entries.add(entry);
    }

    // Merge the edits per file, auto edits first, in finding order.
    final autoByPath = <String, List<FixEdit>>{};
    final patchByPath = <String, List<FixEdit>>{};
    for (final entry in entries) {
      for (final edit in entry.edits) {
        final bucket =
            entry.status == FixStatus.autoFixed ? autoByPath : patchByPath;
        bucket.putIfAbsent(edit.path, () => <FixEdit>[]).add(edit);
      }
    }

    final fileChanges = <FileChange>[];
    for (final path in <String>{...autoByPath.keys, ...patchByPath.keys}) {
      final source = filesByPath[path];
      final absolutePath =
          source?.absolutePath ?? p.join(context.rootPath, path);
      var before = source?.text ?? '';
      if (path == '.gitignore') before = _readGitignore(context.rootPath);
      var after = before;
      for (final edit in autoByPath[path] ?? const <FixEdit>[]) {
        after = edit.transform(after);
      }
      fileChanges.add(FileChange(
        path: path,
        absolutePath: absolutePath,
        before: before,
        after: after,
        autoEdits: autoByPath[path] ?? const <FixEdit>[],
        patchEdits: patchByPath[path] ?? const <FixEdit>[],
      ));
    }
    fileChanges.sort((a, b) => a.path.compareTo(b.path));

    if (result.findings.isEmpty) {
      warnings.add('fix.note.nothingToFix');
    }

    return FixPlan(
      rootPath: context.rootPath,
      entries: entries,
      files: fileChanges,
      skippedFiles: skippedFiles,
      warnings: warnings,
    );
  }

  FixEntry _propose(Finding finding, FixerContext context) {
    for (final fixer in fixers) {
      if (!fixer.handles(finding)) continue;
      final proposed = fixer.propose(finding, context);
      if (proposed != null) return proposed;
    }
    return FixEntry(
      finding: finding,
      status: FixStatus.manual,
      reasonKey: manualReasonFor(finding),
      params: <String, String>{'rule': finding.ruleId},
      rotate: finding.checkId == 'SA-SECRET',
    );
  }

  static String _readGitignore(String rootPath) {
    final file = File(p.join(rootPath, '.gitignore'));
    try {
      return file.readAsStringSync();
    } on Object {
      return '';
    }
  }
}

/// The reason a finding stays manual, by check and rule.
String manualReasonFor(Finding finding) {
  if (finding.ruleId == 'SA-ANDROID-EXPORTED' ||
      finding.ruleId == 'SA-ANDROID-INTENT_FILTER') {
    return 'fix.reason.exportedComponent';
  }
  if (finding.ruleId == 'SA-BUILD-DART_DEFINE_SECRET') {
    return 'fix.reason.dartDefine';
  }
  if (finding.ruleId == 'SA-DEPS-NO_OSV_ECOSYSTEM') {
    return 'fix.reason.dependencyUnchecked';
  }
  return switch (finding.checkId) {
    'SA-SECRET' => 'fix.reason.secret',
    'SA-DEPS' => 'fix.reason.dependency',
    'SA-FIREBASE' => 'fix.reason.firebase',
    'SA-IOS' => 'fix.reason.ios',
    'SA-DATA' => 'fix.reason.data',
    'SA-STORAGE' => 'fix.reason.storage',
    'SA-ANDROID' => 'fix.reason.androidBehaviour',
    'SA-BUILD' => 'fix.reason.buildScript',
    'SA-PROTECT' => 'fix.reason.protection',
    _ => 'fix.reason.unknown',
  };
}
