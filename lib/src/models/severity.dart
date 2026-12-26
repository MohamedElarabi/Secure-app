/// Finding severity, ordered from least to most serious.
enum Severity {
  info(0, 'info'),
  low(1, 'low'),
  medium(2, 'medium'),
  high(3, 'high'),
  critical(4, 'critical');

  const Severity(this.rank, this.id);

  /// Higher means more serious.
  final int rank;

  /// Stable identifier used in JSON, config files and CLI flags.
  final String id;

  /// Returns null when [value] is not a known severity.
  static Severity? tryParse(String? value) {
    if (value == null) return null;
    final normalized = value.trim().toLowerCase();
    for (final severity in Severity.values) {
      if (severity.id == normalized) return severity;
    }
    return null;
  }

  bool isAtLeast(Severity other) => rank >= other.rank;

  /// Most serious first.
  static int compare(Severity a, Severity b) => b.rank.compareTo(a.rank);
}
