/// CVSS v3.0 and v3.1 base scores, computed from the vector string.
///
/// OSV carries the vector in `severity[].score`; the number in the report is
/// this calculation, not a value copied from somewhere else. The formulas are
/// the ones in the CVSS v3.1 specification, section 7.1.
library;

/// Base score for [vector], or null when it is missing or not a CVSS v3 vector.
///
/// v3.0 and v3.1 differ only in how the scope-changed case rounds, and the
/// specification's `Roundup` is used for both.
double? cvssBaseScore(String? vector) {
  if (vector == null) return null;
  final trimmed = vector.trim();
  if (!trimmed.startsWith('CVSS:3.')) return null;
  final metrics = <String, String>{};
  for (final part in trimmed.split('/')) {
    final colon = part.indexOf(':');
    if (colon <= 0) continue;
    metrics[part.substring(0, colon)] = part.substring(colon + 1);
  }

  const av = <String, double>{'N': 0.85, 'A': 0.62, 'L': 0.55, 'P': 0.2};
  const ac = <String, double>{'L': 0.77, 'H': 0.44};
  const ui = <String, double>{'N': 0.85, 'R': 0.62};
  const cia = <String, double>{'H': 0.56, 'L': 0.22, 'N': 0.0};

  final attackVector = av[metrics['AV']];
  final attackComplexity = ac[metrics['AC']];
  final privileges = metrics['PR'];
  final userInteraction = ui[metrics['UI']];
  final scope = metrics['S'];
  final confidentiality = cia[metrics['C']];
  final integrity = cia[metrics['I']];
  final availability = cia[metrics['A']];
  if (attackVector == null ||
      attackComplexity == null ||
      privileges == null ||
      userInteraction == null ||
      confidentiality == null ||
      integrity == null ||
      availability == null) {
    return null;
  }
  if (scope != 'U' && scope != 'C') return null;

  final changed = scope == 'C';
  final privilegeWeight = changed
      ? const <String, double>{'N': 0.85, 'L': 0.68, 'H': 0.5}[privileges]
      : const <String, double>{'N': 0.85, 'L': 0.62, 'H': 0.27}[privileges];
  if (privilegeWeight == null) return null;

  final iss = 1 - (1 - confidentiality) * (1 - integrity) * (1 - availability);
  final impact =
      changed ? 7.52 * (iss - 0.029) - 3.25 * _pow(iss - 0.02, 15) : 6.42 * iss;
  final exploitability = 8.22 *
      attackVector *
      attackComplexity *
      privilegeWeight *
      userInteraction;

  if (impact <= 0) return 0.0;
  final raw = changed
      ? _roundUp(_min(1.08 * (impact + exploitability), 10))
      : _roundUp(_min(impact + exploitability, 10));
  return raw;
}

double _min(double a, double b) => a < b ? a : b;

double _pow(double base, int exponent) {
  var result = 1.0;
  for (var index = 0; index < exponent; index++) {
    result *= base;
  }
  return result;
}

/// The specification's Roundup: the smallest number, to one decimal, at or
/// above the input.
///
/// The epsilon matters: 7.5 computed from the formula often lands a hair above
/// 7.5 in binary, and a plain ceiling would turn it into 7.6.
double _roundUp(double value) {
  final scaled = value * 10;
  final floored = scaled.floorToDouble();
  if (scaled - floored < 1e-6) return floored / 10;
  return (floored + 1) / 10;
}

/// The band a score falls in, matching the CVSS v3.1 qualitative scale.
String? cvssBand(double? score) {
  if (score == null) return null;
  if (score == 0) return 'none';
  if (score < 4) return 'low';
  if (score < 7) return 'medium';
  if (score < 9) return 'high';
  return 'critical';
}
