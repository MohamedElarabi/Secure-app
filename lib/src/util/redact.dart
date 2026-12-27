import '../../redact.dart';

/// Keeps evidence readable while removing the parts that must not be printed.
///
/// Every method here goes through [Redactor], so the scanner and the library it
/// ships use one implementation: if the report hides a value, the same rule hid
/// it in the finding.
class Redact {
  const Redact._();

  /// Evidence shape: a short head and tail, so a finding can be recognised, and
  /// never enough of the value to use it.
  static final Redactor redactor = Redactor(mask: Mask.keepEnds());

  /// Masks long digit runs (card numbers, national ids, account numbers).
  static String digits(String text) => text.replaceAllMapped(
        RegExp(r'\d{9,}'),
        (match) => '${match.group(0)!.substring(0, 2)}${'*' * 8}',
      );

  /// Collapses whitespace and cuts to [max] characters.
  static String clip(String text, {int max = 180}) {
    final collapsed = text.trim().replaceAll(RegExp(r'\s+'), ' ');
    if (collapsed.length <= max) return collapsed;
    return '${collapsed.substring(0, max - 1)}…';
  }

  /// Evidence for a code line: every sensitive value masked, then clipped.
  static String code(String text, {int max = 180}) =>
      clip(redactor.redactText(text), max: max);
}
