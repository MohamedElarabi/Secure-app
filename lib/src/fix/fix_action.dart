import '../models/finding.dart';

/// What `secure_app fix` can do about one finding.
enum FixStatus {
  /// A deterministic, low risk change the tool makes by itself.
  autoFixed('auto-fixed'),

  /// The tool can produce the exact patch, but applying it is a decision with
  /// breakage risk, so it prints the patch and leaves the file alone.
  patchAvailable('patch-available'),

  /// Needs a human: the change is not deterministic, or rewriting it would
  /// break the app or hide the leak.
  manual('manual');

  const FixStatus(this.id);

  /// Stable identifier used in output, JSON and docs.
  final String id;
}

/// One change to one file, expressed as a transformation of its text.
class FixEdit {
  const FixEdit({
    required this.path,
    required this.labelKey,
    required this.transform,
    this.params = const <String, String>{},
  });

  /// Project relative path.
  final String path;

  /// Catalogue key describing the change, e.g. `fix.edit.allowBackup`.
  final String labelKey;

  final Map<String, String> params;

  /// Returns the new file text, or the input unchanged when the change does not
  /// apply to what is actually on disk.
  final String Function(String content) transform;
}

/// The decision for a single finding.
class FixEntry {
  const FixEntry({
    required this.finding,
    required this.status,
    required this.reasonKey,
    this.params = const <String, String>{},
    this.edits = const <FixEdit>[],
    this.rotate = false,
  });

  final Finding finding;
  final FixStatus status;

  /// Catalogue key: what was changed, or why nothing was.
  final String reasonKey;

  final Map<String, String> params;

  final List<FixEdit> edits;

  /// True for a credential file: it is ignored from now on, but the credential
  /// itself is already in history and must be rotated.
  final bool rotate;

  String get location => finding.location;
}

/// A file the plan wants to rewrite.
class FileChange {
  FileChange({
    required this.path,
    required this.absolutePath,
    required this.before,
    required this.after,
    required this.autoEdits,
    required this.patchEdits,
  });

  final String path;
  final String absolutePath;
  final String before;

  /// Text after the auto edits, in the order they were proposed.
  final String after;

  final List<FixEdit> autoEdits;
  final List<FixEdit> patchEdits;

  bool get changed => before != after;

  /// Text after every edit, including the patch-only ones. Used for the
  /// "patch available" section only.
  String get withPatches {
    var text = after;
    for (final edit in patchEdits) {
      text = edit.transform(text);
    }
    return text;
  }
}

/// A file the fixer refused to touch.
class SkippedFile {
  const SkippedFile(
      {required this.path,
      required this.reasonKey,
      this.params = const <String, String>{}});

  final String path;
  final String reasonKey;
  final Map<String, String> params;
}

/// Everything `secure_app fix` decided, before or after writing.
class FixPlan {
  FixPlan({
    required this.rootPath,
    required this.entries,
    required this.files,
    required this.skippedFiles,
    required this.warnings,
    this.applied = false,
    this.writtenPaths = const <String>[],
  });

  final String rootPath;
  final List<FixEntry> entries;
  final List<FileChange> files;
  final List<SkippedFile> skippedFiles;
  final List<String> warnings;

  /// True once the auto edits are on disk.
  final bool applied;

  final List<String> writtenPaths;

  List<FixEntry> withStatus(FixStatus status) =>
      entries.where((entry) => entry.status == status).toList(growable: false);

  int get autoCount => withStatus(FixStatus.autoFixed).length;
  int get patchCount => withStatus(FixStatus.patchAvailable).length;
  int get manualCount => withStatus(FixStatus.manual).length;

  List<FileChange> get changedFiles =>
      files.where((file) => file.changed).toList(growable: false);

  bool get hasWork => changedFiles.isNotEmpty;

  FixPlan appliedWith(List<String> written) => FixPlan(
        rootPath: rootPath,
        entries: entries,
        files: files,
        skippedFiles: skippedFiles,
        warnings: warnings,
        applied: true,
        writtenPaths: written,
      );
}
