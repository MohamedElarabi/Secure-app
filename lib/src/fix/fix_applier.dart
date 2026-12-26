import '../util/atomic_write.dart';
import 'fix_action.dart';

/// Writes the auto edits of a plan to disk, one atomic write per file.
class FixApplier {
  const FixApplier._();

  /// Returns the paths that were written. A file whose text did not change is
  /// not touched, which is what makes a second run a no-op.
  static List<String> apply(FixPlan plan) {
    final written = <String>[];
    for (final file in plan.files) {
      if (!file.changed) continue;
      AtomicWrite.writeString(file.absolutePath, file.after);
      written.add(file.path);
    }
    return written;
  }
}
