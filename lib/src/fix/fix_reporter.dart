import '../i18n/strings.dart';
import '../util/ansi.dart';
import 'diff.dart';
import 'fix_action.dart';

/// Renders a fix plan for the terminal.
class FixReporter {
  FixReporter({
    this.useColor = true,
    this.width = 100,
    this.version = '0.3.1',
    this.dryRun = true,
    this.gitSummary,
    this.onlyRule,
    this.onlyCategory,
  });

  final bool useColor;
  final int width;
  final String version;
  final bool dryRun;

  /// Already localized one-line summary of the git working tree.
  final String? gitSummary;

  final String? onlyRule;
  final String? onlyCategory;

  String render(FixPlan plan, L10n l10n) {
    final buffer = StringBuffer();
    buffer.writeln(_paint('secure_app $version', Ansi.bold));
    buffer.writeln('${l10n.t('ui.fix.title')}: ${plan.rootPath}');
    buffer.writeln(dryRun
        ? _paint(l10n.t('ui.fix.modeDryRun'), Ansi.yellow)
        : _paint(l10n.t('ui.fix.modeApply'), Ansi.bold));
    final git = gitSummary;
    if (git != null) buffer.writeln(git);
    if (onlyRule != null) {
      buffer.writeln('${l10n.t('ui.fix.onlyRule')}: $onlyRule');
    }
    if (onlyCategory != null) {
      buffer.writeln('${l10n.t('ui.fix.onlyCategory')}: $onlyCategory');
    }

    if (plan.entries.isEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(l10n.t('ui.fix.nothingToFix'), Ansi.green));
      return buffer.toString();
    }

    final auto = plan.withStatus(FixStatus.autoFixed);
    final patch = plan.withStatus(FixStatus.patchAvailable);
    final manual = plan.withStatus(FixStatus.manual);

    _section(buffer, l10n, 'ui.fix.sectionAuto', auto.length,
        l10n.t('ui.fix.sectionAutoNote'));
    for (final entry in auto) {
      _entry(buffer, entry, l10n.t(entry.reasonKey, entry.params), Ansi.green);
    }

    if (patch.isNotEmpty) {
      _section(buffer, l10n, 'ui.fix.sectionPatch', patch.length,
          l10n.t('ui.fix.sectionPatchNote'));
      for (final entry in patch) {
        _entry(
            buffer, entry, l10n.t(entry.reasonKey, entry.params), Ansi.yellow);
      }
    }

    _section(buffer, l10n, 'ui.fix.sectionManual', manual.length,
        l10n.t('ui.fix.sectionManualNote'));
    for (final entry in manual) {
      _entry(buffer, entry, l10n.t(entry.reasonKey, entry.params), Ansi.grey);
    }

    // One line per file, not per finding: a file with six secrets still needs
    // one rotation, and repeating the same sentence six times hides that.
    final rotateFiles = <String>{};
    for (final entry in plan.entries.where((entry) => entry.rotate)) {
      final file = entry.finding.file;
      if (file != null) rotateFiles.add(file);
    }
    if (rotateFiles.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(
          '${l10n.t('ui.fix.sectionRotate')} (${rotateFiles.length})',
          Ansi.red + Ansi.bold));
      buffer.writeln('  ${l10n.t('ui.fix.rotateNote')}');
      for (final file in rotateFiles) {
        buffer.writeln('  ${file.padRight(44)} ${l10n.t('ui.fix.rotateLine')}');
      }
    }

    if (plan.skippedFiles.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(
          '${l10n.t('ui.fix.sectionSkipped')} (${plan.skippedFiles.length})',
          Ansi.yellow));
      for (final skipped in plan.skippedFiles) {
        buffer.writeln(
            '  ${skipped.path}  ${l10n.t(skipped.reasonKey, skipped.params)}');
      }
    }

    final changed = plan.changedFiles;
    if (changed.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(
        '${l10n.t('ui.fix.sectionDiff')} (${changed.length})',
        Ansi.bold,
      ));
      buffer.writeln(_paint('  ${l10n.t('ui.fix.sectionDiffNote')}', Ansi.dim));
      for (final file in changed) {
        buffer.writeln();
        buffer.write(unifiedDiff(file.path, file.before, file.after).render());
      }
    }

    // A patch-only change is shown as a patch, in its own section, so it can
    // never be mistaken for something the run wrote.
    final patchOnly = plan.files
        .where((file) => !file.changed && file.patchEdits.isNotEmpty)
        .toList();
    if (patchOnly.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(
          '${l10n.t('ui.fix.sectionPatchDiff')} (${patchOnly.length})',
          Ansi.yellow));
      buffer.writeln(
          _paint('  ${l10n.t('ui.fix.sectionPatchDiffNote')}', Ansi.dim));
      for (final file in patchOnly) {
        buffer.writeln();
        buffer.write(
            unifiedDiff(file.path, file.before, file.withPatches).render());
      }
    }

    buffer.writeln();
    final parts = <String>[
      '${l10n.t('ui.fix.autoCount')}: ${plan.autoCount}',
      '${l10n.t('ui.fix.patchCount')}: ${plan.patchCount}',
      '${l10n.t('ui.fix.manualCount')}: ${plan.manualCount}',
      '${l10n.t('ui.fix.filesChanged')}: ${changed.length}',
    ];
    buffer.writeln(parts.join('  ·  '));
    if (plan.applied) {
      buffer.writeln(
          '${l10n.t('ui.fix.wrote')}: ${plan.writtenPaths.isEmpty ? l10n.t('ui.fix.nothing') : plan.writtenPaths.join(', ')}');
    } else if (changed.isNotEmpty) {
      buffer.writeln(_paint(l10n.t('ui.fix.dryRunNote'), Ansi.dim));
    }
    return buffer.toString();
  }

  void _section(
      StringBuffer buffer, L10n l10n, String key, int count, String note) {
    buffer.writeln();
    buffer.writeln(_paint('${l10n.t(key)} ($count)', Ansi.bold));
    if (count > 0) buffer.writeln(_paint('  $note', Ansi.dim));
  }

  void _entry(StringBuffer buffer, FixEntry entry, String label, String color) {
    final location = entry.location.padRight(44);
    buffer.writeln(
        '  ${entry.finding.ruleId.padRight(30)} ${_paint(location, color)} $label');
  }

  String _paint(String text, String code) =>
      Ansi.paint(text, code, enabled: useColor);
}

/// Renders the manual-guidance section of the report as plain text, so it can
/// be committed under docs/ and read without a terminal.
String renderManualReport(FixPlan plan, L10n l10n, {String version = '0.3.1'}) {
  final buffer = StringBuffer();
  buffer.writeln('secure_app $version  ·  fix report');
  buffer.writeln('Project: ${plan.rootPath}');
  buffer.writeln();
  buffer.writeln(
      'AUTO-FIXED: ${plan.autoCount}   PATCH AVAILABLE: ${plan.patchCount}   MANUAL: ${plan.manualCount}');
  buffer.writeln();
  final byReason = <String, List<FixEntry>>{};
  for (final entry in plan.withStatus(FixStatus.manual)) {
    byReason.putIfAbsent(entry.reasonKey, () => <FixEntry>[]).add(entry);
  }
  for (final entry in plan.withStatus(FixStatus.patchAvailable)) {
    byReason.putIfAbsent(entry.reasonKey, () => <FixEntry>[]).add(entry);
  }
  byReason.forEach((key, entries) {
    buffer.writeln('${l10n.t(key, entries.first.params)}  (${entries.length})');
    for (final entry in entries) {
      buffer.writeln(
          '    ${entry.finding.ruleId.padRight(32)} ${entry.location}');
    }
    buffer.writeln();
  });
  return buffer.toString();
}
