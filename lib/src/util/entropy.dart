import 'dart:math' as math;

import '../../redact.dart';

/// Shannon entropy in bits per character.
double shannonEntropy(String value) {
  if (value.isEmpty) return 0;
  final counts = <int, int>{};
  for (final unit in value.codeUnits) {
    counts[unit] = (counts[unit] ?? 0) + 1;
  }
  var entropy = 0.0;
  counts.forEach((_, count) {
    final probability = count / value.length;
    entropy -= probability * (math.log(probability) / math.ln2);
  });
  return entropy;
}

/// True when the character mix looks like a generated key rather than prose.
bool hasMixedCharset(String value) {
  final hasLower = value.contains(RegExp('[a-z]'));
  final hasUpper = value.contains(RegExp('[A-Z]'));
  final hasDigit = value.contains(RegExp('[0-9]'));
  final classes =
      [hasLower, hasUpper, hasDigit].where((present) => present).length;
  return classes >= 2;
}

/// True when the string looks like a generated credential.
bool looksHighEntropy(String value,
    {int minLength = 24, double threshold = 4.3}) {
  if (value.length < minLength) return false;
  if (value.contains(' ')) return false;
  if (!hasMixedCharset(value)) return false;
  return shannonEntropy(value) >= threshold;
}

/// Masks a secret so a report never prints it in full.
String maskSecret(String value) => Mask.keepEnds().apply(value.trim());
