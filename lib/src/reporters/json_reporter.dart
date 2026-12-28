import 'dart:convert';

import '../i18n/strings.dart';
import '../models/finding.dart';
import '../models/scan_result.dart';
import '../models/severity.dart';
import 'reporter.dart';

/// Machine readable report for CI and dashboards.
class JsonReporter implements Reporter {
  JsonReporter({this.version = '0.1.0', this.pretty = true});

  final String version;
  final bool pretty;

  @override
  String render(ScanResult result, L10n l10n) {
    final encoder =
        pretty ? const JsonEncoder.withIndent('  ') : const JsonEncoder();
    return encoder.convert(toMap(result, l10n));
  }

  Map<String, dynamic> toMap(ScanResult result, L10n l10n) {
    final counts = result.countsBySeverity;
    return <String, dynamic>{
      'schemaVersion': '1',
      'tool': <String, dynamic>{'name': 'secure_app', 'version': version},
      'generatedAt': result.finishedAt.toIso8601String(),
      'language': l10n.languageCode,
      'root': result.rootPath,
      'project': <String, dynamic>{
        'type': result.projectTypeKey.replaceFirst('project.type.', ''),
        'typeLabel': l10n.t(result.projectTypeKey),
        'evidence': result.projectEvidence,
      },
      'summary': <String, dynamic>{
        'total': result.total,
        'notes': result.notes.length,
        'bySeverity': counts,
        'muted': result.muted.length,
        if (result.protectionStatus.isNotEmpty)
          'protection':
              result.protectionStatus.map((status) => status.toJson()).toList(),
        'skipped': result.skipped.length,
        'checksRun': result.checksRun.length,
        'failOn': result.failOn?.id,
        'failed': result.shouldFail,
        'exitCode': result.exitCode,
        'durationMs': result.duration.inMilliseconds,
      },
      'findings':
          result.problems.map((finding) => _finding(finding, l10n)).toList(),
      'notes': result.notes.map((finding) => _finding(finding, l10n)).toList(),
      'muted': result.muted
          .map((muted) => <String, dynamic>{
                ..._finding(muted.finding, l10n),
                if (muted.until != null) 'until': _formatDate(muted.until!),
                if (muted.reason != null) 'reason': muted.reason,
              })
          .toList(),
      'skipped': result.skipped
          .map((skipped) => <String, dynamic>{
                'check': skipped.checkId,
                'reason': l10n.t(skipped.reasonKey, skipped.params),
                'reasonKey': skipped.reasonKey,
              })
          .toList(),
      'checksRun': result.checksRun,
      if (result.dependencies != null)
        'dependencies': result.dependencies!.toJson(),
    };
  }

  Map<String, dynamic> _finding(Finding finding, L10n l10n) {
    final params = finding.localizedParams(l10n);
    return <String, dynamic>{
      ...finding.toJson(),
      'message': l10n.t('${finding.messageKey}.title', params),
      'why': l10n.t('${finding.messageKey}.why', params),
      'fix': l10n.t('${finding.messageKey}.fix', params),
    };
  }

  static String _formatDate(DateTime date) =>
      '${date.year.toString().padLeft(4, '0')}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')}';
}

/// Severity ids in report order, most serious first.
List<String> severityOrder() =>
    Severity.values.reversed.map((severity) => severity.id).toList();
