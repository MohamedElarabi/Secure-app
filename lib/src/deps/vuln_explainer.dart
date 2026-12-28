import '../i18n/strings.dart';
import 'deps_report.dart';

/// A plain language explanation of one advisory: what it is, and what it means
/// for the app that ships it.
class VulnExplanation {
  const VulnExplanation({required this.problem, required this.impact});

  final String problem;
  final String impact;
}

/// Which explanation class an advisory belongs to, from its CWE.
///
/// The class decides the wording, so the report explains a whole family of
/// flaws once instead of translating each advisory's English summary. An
/// advisory that names no CWE, or one outside this table, falls back to
/// [otherClass].
const String otherClass = 'other';

String vulnClassId(String? cwe) {
  final number = _cweNumber(cwe);
  if (number == null) return otherClass;
  for (final entry in _classes.entries) {
    if (entry.value.contains(number)) return entry.key;
  }
  return otherClass;
}

int? _cweNumber(String? cwe) {
  if (cwe == null) return null;
  final match = RegExp(r'(\d+)').firstMatch(cwe);
  if (match == null) return null;
  return int.tryParse(match.group(1)!);
}

/// CWE to class. A class names the family the wording covers; several CWEs
/// share one because the practical consequence for the app is the same.
const Map<String, Set<int>> _classes = <String, Set<int>>{
  'injection': <int>{74, 75, 77, 78, 88, 93, 113, 114, 117, 643, 644},
  'xss': <int>{79, 80, 83, 87},
  'exposure': <int>{200, 201, 203, 209, 213, 215, 312, 359, 532, 538, 540},
  'tls': <int>{295, 296, 297, 298, 299, 300, 322},
  // Signature and integrity verification is not a TLS question: a JWT or a
  // signed payload that is accepted without checking its signature is forged
  // whatever the transport did.
  'signature': <int>{345, 347, 354},
  'path': <int>{22, 23, 36, 37, 59, 61},
  'auth': <int>{287, 288, 290, 294, 306, 384, 613, 640},
  'authz': <int>{269, 285, 639, 862, 863},
  'dos': <int>{400, 401, 404, 409, 770, 834, 1333},
  'deserialization': <int>{502, 915},
  // A hard-coded credential is not an authentication bypass: nothing is being
  // checked at all, the key is simply there to read.
  'credentials': <int>{259, 321, 522, 798, 1188},
  'ssrf': <int>{918},
  'prototype': <int>{471, 1321},
  'redirect': <int>{601},
  'xxe': <int>{611, 776},
  'memory': <int>{119, 120, 125, 190, 416, 476, 787},
  'validation': <int>{20, 116, 128, 129, 444, 470},
};

/// Explains [finding] in the language of [l10n].
///
/// The package and version are always filled in, so the sentence names the
/// thing the reader has to upgrade. The advisory's own summary is used only for
/// a class this table does not know.
VulnExplanation explainVulnerability(DepsFinding finding, L10n l10n) {
  final classId = vulnClassId(finding.vulnerability.cwe);
  final params = <String, String>{
    'package': finding.package.name,
    'version': finding.package.version,
    'cwe': finding.vulnerability.cwe ?? '',
    'summary': shortenSummary(finding.vulnerability.summary),
  };
  return VulnExplanation(
    problem: l10n.t('deps.class.$classId.problem', params),
    impact: l10n.t('deps.class.$classId.impact', params),
  );
}

/// The advisory summary cut to its first sentence, so a fallback explanation
/// stays readable in a table.
String shortenSummary(String? summary) {
  if (summary == null || summary.trim().isEmpty) return '';
  final text = summary.trim().replaceAll(RegExp(r'\s+'), ' ');
  final stop = text.indexOf('. ');
  final sentence = stop > 0 ? text.substring(0, stop + 1) : text;
  if (sentence.length <= 160) return sentence;
  return '${sentence.substring(0, 159).trimRight()}…';
}
