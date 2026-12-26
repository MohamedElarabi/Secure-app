import '../i18n/strings.dart';
import 'severity.dart';

/// A single issue reported by a check.
///
/// Everything human readable is looked up from the message catalogue by
/// [messageKey]; [params] only carries language neutral data (paths, package
/// names, versions, counts) that gets substituted into those strings.
class Finding {
  const Finding({
    required this.checkId,
    required this.ruleId,
    required this.messageKey,
    required this.severity,
    required this.masvs,
    this.file,
    this.line,
    this.params = const <String, String>{},
    this.evidence,
    this.referenceUrl,
  });

  /// Check that produced the finding, e.g. `SA-SECRET`.
  final String checkId;

  /// Rule inside the check, e.g. `SA-SECRET-AWS`. Used by config muting.
  final String ruleId;

  /// Base key in the message catalogue, e.g. `SECRET.AWS_ACCESS_KEY`.
  final String messageKey;

  final Severity severity;

  /// OWASP MASVS v2.1 control, e.g. `MASVS-STORAGE-1`.
  final String masvs;

  /// Project relative path, using forward slashes.
  final String? file;

  /// 1-based line number when the finding is tied to a line.
  final int? line;

  /// Substituted into `{placeholders}` in the catalogued strings.
  final Map<String, String> params;

  /// Language neutral snippet (a masked value, an XML attribute, a version).
  final String? evidence;

  final String? referenceUrl;

  /// Where the finding is, for display.
  String get location {
    final path = file;
    if (path == null) return '';
    final number = line;
    return number == null ? path : '$path:$number';
  }

  /// Stable identity used for muting. Deliberately excludes severity so that a
  /// mute survives a severity re-tune.
  String get fingerprint => '$ruleId|${file ?? ''}';

  /// [params] with the data class id resolved to a translated label.
  Map<String, String> localizedParams(L10n l10n) {
    final out = Map<String, String>.from(params);
    final classId = params['classId'];
    if (classId != null) out['class'] = l10n.t('data.class.$classId');
    return out;
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'rule': ruleId,
        'check': checkId,
        'severity': severity.id,
        'masvs': masvs,
        if (file != null) 'file': file,
        if (line != null) 'line': line,
        if (evidence != null) 'evidence': evidence,
        if (referenceUrl != null) 'reference': referenceUrl,
        'params': params,
      };

  /// Copy with a different severity (used by config severity overrides).
  Finding withSeverity(Severity value) => Finding(
        checkId: checkId,
        ruleId: ruleId,
        messageKey: messageKey,
        severity: value,
        masvs: masvs,
        file: file,
        line: line,
        params: params,
        evidence: evidence,
        referenceUrl: referenceUrl,
      );
}
