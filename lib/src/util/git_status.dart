import 'dart:io';

/// Result of looking at the git working tree that contains a project.
class GitState {
  const GitState({
    required this.isRepository,
    this.root,
    this.dirtyPaths = const <String>[],
    this.error,
  });

  /// False when the project is not inside a git working tree, or git is not
  /// installed. The fixer then says so and cannot check anything.
  final bool isRepository;

  /// Absolute path of the working tree root.
  final String? root;

  /// Changed, staged or untracked paths reported by git.
  final List<String> dirtyPaths;

  /// Why the check could not run, when it could not.
  final String? error;

  bool get isClean => isRepository && dirtyPaths.isEmpty;
  bool get isDirty => isRepository && dirtyPaths.isNotEmpty;
}

/// Reads `git status --porcelain` for the repository that contains [directory].
///
/// Runs git as a child process on purpose: parsing `.git` by hand would get the
/// worktree, submodule and bare repository cases wrong.
class GitStatus {
  const GitStatus._();

  static GitState read(String directory) {
    final rootResult =
        _run(<String>['rev-parse', '--show-toplevel'], directory);
    if (rootResult == null) {
      return const GitState(
          isRepository: false,
          error: 'git is not installed or could not be run');
    }
    if (rootResult.exitCode != 0) {
      return const GitState(isRepository: false);
    }
    final root = rootResult.stdout.toString().trim();
    if (root.isEmpty) return const GitState(isRepository: false);

    final statusResult = _run(
        <String>['status', '--porcelain', '--untracked-files=normal'],
        directory);
    if (statusResult == null || statusResult.exitCode != 0) {
      return GitState(
        isRepository: true,
        root: root,
        error: 'git status failed',
      );
    }
    final dirty = statusResult.stdout
        .toString()
        .split('\n')
        .map((line) => line.trimRight())
        .where((line) => line.trim().isNotEmpty)
        .map(_pathOf)
        .where((path) => path.isNotEmpty)
        .toList(growable: false);
    return GitState(isRepository: true, root: root, dirtyPaths: dirty);
  }

  /// ` M path`, `?? path`, `R  old -> new`: the last field is the path.
  ///
  /// The two status columns come first and are positional, so the line is cut
  /// at index 3 and never trimmed before that: a leading space is part of the
  /// format.
  static String _pathOf(String line) {
    var text = line.length > 3 ? line.substring(3) : line;
    final arrow = text.indexOf(' -> ');
    if (arrow >= 0) text = text.substring(arrow + 4);
    return text.trim().replaceAll('"', '');
  }

  static ProcessResult? _run(List<String> arguments, String directory) {
    try {
      return Process.runSync('git', arguments,
          workingDirectory: directory, runInShell: false);
    } on ProcessException {
      return null;
    }
  }
}
