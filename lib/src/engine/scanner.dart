import '../config/config.dart';
import '../models/finding.dart';
import '../models/protection_status.dart';
import '../models/scan_result.dart';
import '../models/severity.dart';
import 'check.dart';
import 'registry.dart';
import 'scan_context.dart';

/// Runs the checks against a context, applies the config and returns a result.
class ScanEngine {
  ScanEngine({required this.config, List<Check>? checks})
      : checks = checks ?? defaultChecks();

  final Config config;
  final List<Check> checks;

  Future<ScanResult> scan(ScanContext context) async {
    final startedAt = DateTime.now();
    final findings = <Finding>[];
    final muted = <MutedFinding>[];
    final skipped = <SkippedCheck>[];
    final ran = <String>[];

    for (final check in checks) {
      if (config.isCheckDisabled(check.id)) {
        skipped.add(
            SkippedCheck(checkId: check.id, reasonKey: 'skip.checkDisabled'));
        continue;
      }
      if (!check.supports(context.project.type)) {
        skipped.add(SkippedCheck(
          checkId: check.id,
          reasonKey: 'skip.unsupportedType',
          params: <String, String>{'type': context.project.type.cliName},
        ));
        continue;
      }
      ran.add(check.id);
      List<Finding> produced;
      try {
        produced = await check.run(context);
      } catch (error) {
        // A broken check must never take the whole scan down.
        skipped.add(SkippedCheck(
          checkId: check.id,
          reasonKey: 'skip.checkFailed',
          params: <String, String>{'error': error.toString()},
        ));
        continue;
      }
      findings.addAll(produced);
    }
    skipped.addAll(context.skipped);

    final kept = <Finding>[];
    for (final finding in findings) {
      if (config.isPathIgnored(finding.file ?? '')) continue;
      final mute = config.muteFor(finding.ruleId, finding.file);
      if (mute != null) {
        if (!mute.isExpired(context.now)) {
          muted.add(MutedFinding(
              finding: finding, until: mute.until, reason: mute.reason));
          continue;
        }
        kept.add(Finding(
          checkId: 'SA-CONFIG',
          ruleId: 'SA-CONFIG-MUTE-EXPIRED',
          messageKey: 'MUTE.EXPIRED',
          severity: Severity.info,
          masvs: finding.masvs,
          file: finding.file,
          line: finding.line,
          params: <String, String>{
            'rule': finding.ruleId,
            'until': _formatDate(mute.until!),
          },
        ));
      }
      kept.add(finding);
    }

    final deduped = _collapseRepeats(_dedupe(kept));
    deduped.sort(_compareFindings);

    return ScanResult(
      rootPath: context.rootPath,
      languageCode: 'en',
      findings: deduped,
      muted: muted,
      skipped: skipped,
      checksRun: ran,
      startedAt: startedAt,
      finishedAt: DateTime.now(),
      failOn: config.failOn,
      projectTypeKey: context.project.type.labelKey,
      projectEvidence: context.project.evidence,
      protectionStatus:
          List<ProtectionStatus>.unmodifiable(context.protectionStatus),
    );
  }

  static List<Finding> _dedupe(List<Finding> findings) {
    final seen = <String>{};
    final out = <Finding>[];
    for (final finding in findings) {
      final key =
          '${finding.ruleId}|${finding.file ?? ''}|${finding.line ?? 0}|'
          '${finding.params.entries.map((entry) => '${entry.key}=${entry.value}').join(',')}';
      if (seen.add(key)) out.add(finding);
    }
    return out;
  }

  /// One finding per distinct problem and file.
  ///
  /// A literal that repeats - an API key in twelve build configurations, a
  /// token in four flavours - is one problem with twelve lines, not twelve
  /// findings. The merged finding keeps the first line, lists the rest and
  /// carries the count.
  static List<Finding> _collapseRepeats(List<Finding> findings) {
    final groups = <String, List<Finding>>{};
    final order = <String>[];
    for (final finding in findings) {
      final key =
          '${finding.ruleId}|${finding.file ?? ''}|${finding.evidence ?? ''}';
      final group = groups.putIfAbsent(key, () {
        order.add(key);
        return <Finding>[];
      });
      group.add(finding);
    }

    final out = <Finding>[];
    for (final key in order) {
      final group = groups[key]!;
      if (group.length == 1) {
        out.add(group.single);
        continue;
      }
      final first = group.first;
      final lines = <int>{
        for (final finding in group)
          if (finding.line != null) finding.line!
      }.toList()
        ..sort();
      out.add(Finding(
        checkId: first.checkId,
        ruleId: first.ruleId,
        messageKey: first.messageKey,
        severity: first.severity,
        masvs: first.masvs,
        file: first.file,
        line: first.line,
        evidence: first.evidence,
        referenceUrl: first.referenceUrl,
        params: <String, String>{
          ...first.params,
          'count': '${group.length}',
          if (lines.isNotEmpty) 'lines': lines.join(', '),
        },
      ));
    }
    return out;
  }

  static int _compareFindings(Finding a, Finding b) {
    final bySeverity = Severity.compare(a.severity, b.severity);
    if (bySeverity != 0) return bySeverity;
    final byFile = (a.file ?? '').compareTo(b.file ?? '');
    if (byFile != 0) return byFile;
    final byLine = (a.line ?? 0).compareTo(b.line ?? 0);
    if (byLine != 0) return byLine;
    return a.ruleId.compareTo(b.ruleId);
  }

  static String _formatDate(DateTime date) =>
      '${date.year.toString().padLeft(4, '0')}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')}';
}
