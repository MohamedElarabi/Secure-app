import 'dart:io';

import 'package:path/path.dart' as p;

import '../fix/diff.dart';
import '../runtime/process_runner.dart';

/// What happened when the fixer tried to move one package.
class DepsFixResult {
  const DepsFixResult({
    required this.package,
    required this.from,
    required this.to,
    required this.applied,
    required this.major,
    this.diff = '',
    this.failure,
    this.failureKind = DepsFixFailure.none,
    this.log = const <String>[],
  });

  final String package;

  /// The constraint as it was in pubspec.yaml.
  final String from;

  /// The constraint the fixer wrote, or would write.
  final String to;

  /// True only when the change is in the file and the tests passed.
  final bool applied;

  /// True when the fixed version is a new major, which can break an API.
  final bool major;

  final String diff;

  /// Why nothing was kept, when [applied] is false.
  final String? failure;

  final DepsFixFailure failureKind;

  /// The commands that ran, in order, for the report.
  final List<String> log;

  bool get isTransitive => failureKind == DepsFixFailure.transitive;
}

/// Why a fix was not kept.
enum DepsFixFailure {
  none,

  /// The package is not named in pubspec.yaml, so there is no constraint to
  /// move; the package that pulls it in has to be upgraded instead.
  transitive,

  /// `pub get` could not resolve the new constraint.
  resolve,

  /// The project's own tests failed on the new version.
  tests,
}

/// Moves one dependency to the version that fixes an advisory, and keeps the
/// change only when the project still builds and its tests pass.
///
/// The whole point is that the developer does not get "upgrade to 5.0.0" and a
/// shrug: either the upgrade is in the file with a green test run behind it, or
/// the file is exactly as it was and the report says where it broke.
class DepsFixer {
  DepsFixer({ProcessRunner? runner, this.timeout = const Duration(minutes: 10)})
      : runner = runner ?? SystemProcessRunner();

  final ProcessRunner runner;
  final Duration timeout;

  Future<DepsFixResult> fix({
    required String rootPath,
    required String package,
    required String resolvedVersion,
    required String fixedVersion,
    bool dryRun = false,
  }) async {
    final pubspecFile = File(p.join(rootPath, 'pubspec.yaml'));
    final lockFile = File(p.join(rootPath, 'pubspec.lock'));
    if (!pubspecFile.existsSync()) {
      return DepsFixResult(
        package: package,
        from: '',
        to: '',
        applied: false,
        major: false,
        failure: 'no pubspec.yaml in $rootPath',
        failureKind: DepsFixFailure.resolve,
      );
    }

    final before = pubspecFile.readAsStringSync();
    final entry = _findConstraint(before, package);
    if (entry == null) {
      return DepsFixResult(
        package: package,
        from: '',
        to: '',
        applied: false,
        major: false,
        failureKind: DepsFixFailure.transitive,
      );
    }

    final current = entry.value;
    final next = '^$fixedVersion';
    final major = _majorOf(fixedVersion) != _majorOf(resolvedVersion);
    if (current == next) {
      return DepsFixResult(
        package: package,
        from: current,
        to: next,
        applied: false,
        major: major,
        failureKind: DepsFixFailure.none,
        failure: 'already at $next',
      );
    }

    final after = _replaceConstraint(before, package, next);
    final diff = unifiedDiff('pubspec.yaml', before, after).render();
    if (dryRun) {
      return DepsFixResult(
        package: package,
        from: current,
        to: next,
        applied: false,
        major: major,
        diff: diff,
        failureKind: DepsFixFailure.none,
      );
    }

    final originalLock =
        lockFile.existsSync() ? lockFile.readAsStringSync() : null;
    final log = <String>[];
    pubspecFile.writeAsStringSync(after);

    final flutterProject = before.contains('sdk: flutter');
    final pubGet = await runner.run(
      flutterProject ? 'flutter' : 'dart',
      <String>['pub', 'get'],
      timeout: timeout,
    );
    log.add('${pubGet.command} -> ${pubGet.exitCode}');
    if (!pubGet.ok) {
      _restore(pubspecFile, before, lockFile, originalLock);
      return DepsFixResult(
        package: package,
        from: current,
        to: next,
        applied: false,
        major: major,
        diff: diff,
        failure: _tail(pubGet.stdout.isEmpty ? pubGet.stderr : pubGet.stdout),
        failureKind: DepsFixFailure.resolve,
        log: log,
      );
    }

    final tests = await runner.run(
      flutterProject ? 'flutter' : 'dart',
      <String>['test'],
      timeout: timeout,
    );
    log.add('${tests.command} -> ${tests.exitCode}');
    if (!tests.ok) {
      _restore(pubspecFile, before, lockFile, originalLock);
      // Put the lock back in step with the restored pubspec.
      await runner.run(
        flutterProject ? 'flutter' : 'dart',
        <String>['pub', 'get'],
        timeout: timeout,
      );
      return DepsFixResult(
        package: package,
        from: current,
        to: next,
        applied: false,
        major: major,
        diff: diff,
        failure: _failureLines(tests.stdout),
        failureKind: DepsFixFailure.tests,
        log: log,
      );
    }

    return DepsFixResult(
      package: package,
      from: current,
      to: next,
      applied: true,
      major: major,
      diff: diff,
      log: log,
    );
  }

  static void _restore(
      File pubspec, String before, File lock, String? originalLock) {
    pubspec.writeAsStringSync(before);
    if (originalLock != null) lock.writeAsStringSync(originalLock);
  }

  /// The first lines that name a failure, so the report says where it broke.
  static String _failureLines(String output) {
    final lines = output
        .split('\n')
        .where((line) =>
            line.contains('Expected:') ||
            line.contains('Actual:') ||
            line.contains('Some tests failed') ||
            line.contains('FAILED') ||
            line.contains('Error:'))
        .take(6)
        .toList();
    if (lines.isEmpty) return _tail(output);
    return lines.join('\n');
  }

  static String _tail(String output) {
    final lines = output.trim().split('\n');
    final tail = lines.length <= 8 ? lines : lines.sublist(lines.length - 8);
    return tail.join('\n');
  }

  static int? _majorOf(String version) {
    final match = RegExp(r'(\d+)').firstMatch(version);
    if (match == null) return null;
    return int.tryParse(match.group(1)!);
  }

  /// The constraint for [package] in a dependencies section, if it is named.
  static _ConstraintEntry? _findConstraint(String pubspec, String package) {
    final lines = pubspec.split('\n');
    var section = '';
    for (var index = 0; index < lines.length; index++) {
      final line = lines[index];
      if (line.trim().isEmpty || line.trimLeft().startsWith('#')) continue;
      final indent = line.length - line.trimLeft().length;
      if (indent == 0) {
        final header = line.trimRight();
        section =
            header.endsWith(':') ? header.substring(0, header.length - 1) : '';
        continue;
      }
      if (section != 'dependencies' &&
          section != 'dev_dependencies' &&
          section != 'dependency_overrides') {
        continue;
      }
      final match =
          RegExp(r'^\s+(' + RegExp.escape(package) + r')\s*:\s*(.+?)\s*$')
              .firstMatch(line);
      if (match != null) {
        return _ConstraintEntry(index, match.group(2)!, indent);
      }
    }
    return null;
  }

  static String _replaceConstraint(
      String pubspec, String package, String constraint) {
    final lines = pubspec.split('\n');
    final entry = _findConstraint(pubspec, package);
    if (entry == null) return pubspec;
    final original = lines[entry.line];
    final indent = ' ' * entry.indent;
    final quote =
        entry.value.contains('"') || entry.value.contains("'") ? '"' : '';
    lines[entry.line] = '$indent$package: $quote$constraint$quote';
    return lines.join('\n').replaceFirst(original, lines[entry.line]);
  }
}

class _ConstraintEntry {
  const _ConstraintEntry(this.line, this.value, this.indent);

  final int line;
  final String value;
  final int indent;
}
