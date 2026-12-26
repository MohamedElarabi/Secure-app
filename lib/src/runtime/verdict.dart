/// What one runtime check concluded.
enum Verdict {
  /// The app did something: it refused, crashed, exited or logged a detection.
  reacted('reacted'),

  /// The app kept running and said nothing. Not proof of a missing protection.
  noReaction('no-reaction'),

  /// The check could not conclude: missing tool, device not in the right state,
  /// no debuggable process, an unsupported image format.
  inconclusive('inconclusive'),

  /// Not run, on purpose: an opt-in check that was not requested.
  skipped('skipped');

  const Verdict(this.id);

  final String id;
}

/// One check's outcome, with the evidence that decided it.
class CheckResult {
  const CheckResult({
    required this.id,
    required this.verdict,
    required this.evidence,
    required this.duration,
    this.noteKey,
    this.params = const <String, String>{},
  });

  /// Stable id, e.g. `root-reaction`.
  final String id;

  final Verdict verdict;

  /// The logcat lines, command output or measurements that decided the verdict.
  final List<String> evidence;

  final Duration duration;

  /// Catalogue key for the sentence that explains the verdict.
  final String? noteKey;

  final Map<String, String> params;
}
