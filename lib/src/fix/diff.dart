/// Line based unified diff, the format `git diff` and `patch` understand.
///
/// Small on purpose: the fixer only ever diffs one file against itself, and it
/// must not need a dependency to do it.
library;

/// One hunk of a unified diff.
class DiffHunk {
  const DiffHunk({
    required this.oldStart,
    required this.oldCount,
    required this.newStart,
    required this.newCount,
    required this.lines,
  });

  final int oldStart;
  final int oldCount;
  final int newStart;
  final int newCount;

  /// Lines prefixed with ` `, `-` or `+`.
  final List<String> lines;

  String header() => '@@ -$oldStart,$oldCount +$newStart,$newCount @@';
}

/// A whole file diff, ready to print or to hand to `patch`.
class UnifiedDiff {
  const UnifiedDiff(
      {required this.path,
      required this.hunks,
      required this.added,
      required this.removed});

  final String path;
  final List<DiffHunk> hunks;
  final int added;
  final int removed;

  bool get isEmpty => hunks.isEmpty;

  String render({String prefix = ''}) {
    final buffer = StringBuffer();
    buffer.writeln('$prefix--- a/$path');
    buffer.writeln('$prefix+++ b/$path');
    for (final hunk in hunks) {
      buffer.writeln('$prefix${hunk.header()}');
      for (final line in hunk.lines) {
        buffer.writeln('$prefix$line');
      }
    }
    return buffer.toString();
  }
}

/// Longest common subsequence based diff. Linear space is not needed here:
/// files the fixer touches are configuration files, not generated output.
UnifiedDiff unifiedDiff(String path, String before, String after,
    {int context = 3}) {
  if (before == after) {
    return UnifiedDiff(
        path: path, hunks: const <DiffHunk>[], added: 0, removed: 0);
  }
  final oldLines = _splitLines(before);
  final newLines = _splitLines(after);

  // Above this size the table would cost more than the diff is worth, so the
  // whole file is reported as replaced. Still a valid patch.
  if (oldLines.length * newLines.length > 4000000) {
    return _replaceEverything(path, oldLines, newLines);
  }

  final ops = _lcsOps(oldLines, newLines);
  final hunks = <DiffHunk>[];
  var added = 0;
  var removed = 0;
  for (final op in ops) {
    if (op.kind == '+') added++;
    if (op.kind == '-') removed++;
  }

  var index = 0;
  while (index < ops.length) {
    if (ops[index].kind == ' ') {
      index++;
      continue;
    }
    var start = index - context;
    if (start < 0) start = 0;
    var end = index;
    var lastChange = index;
    while (end < ops.length) {
      if (ops[end].kind != ' ') {
        lastChange = end;
        end++;
        continue;
      }
      // A run of unchanged lines longer than 2 * context closes the hunk.
      var runEnd = end;
      while (runEnd < ops.length && ops[runEnd].kind == ' ') {
        runEnd++;
      }
      if (runEnd - end > context * 2) break;
      end = runEnd;
    }
    var stop = lastChange + context + 1;
    if (stop > ops.length) stop = ops.length;

    var oldStart = 1;
    var newStart = 1;
    for (var i = 0; i < start; i++) {
      if (ops[i].kind != '+') oldStart++;
      if (ops[i].kind != '-') newStart++;
    }
    final body = <String>[];
    var oldCount = 0;
    var newCount = 0;
    for (var i = start; i < stop; i++) {
      final op = ops[i];
      body.add('${op.kind}${op.text}');
      if (op.kind != '+') oldCount++;
      if (op.kind != '-') newCount++;
    }
    hunks.add(DiffHunk(
      oldStart: oldCount == 0 ? oldStart - 1 : oldStart,
      oldCount: oldCount,
      newStart: newCount == 0 ? newStart - 1 : newStart,
      newCount: newCount,
      lines: body,
    ));
    index = stop;
  }

  return UnifiedDiff(path: path, hunks: hunks, added: added, removed: removed);
}

/// Splits into lines without the empty element a trailing newline produces, so
/// a diff does not grow a phantom blank line at the end of a file.
List<String> _splitLines(String text) {
  if (text.isEmpty) return const <String>[];
  final lines = text.split('\n');
  if (lines.isNotEmpty && lines.last.isEmpty) lines.removeLast();
  return lines;
}

UnifiedDiff _replaceEverything(
    String path, List<String> oldLines, List<String> newLines) {
  final body = <String>[
    for (final line in oldLines) '-$line',
    for (final line in newLines) '+$line',
  ];
  return UnifiedDiff(
    path: path,
    hunks: <DiffHunk>[
      DiffHunk(
        oldStart: 1,
        oldCount: oldLines.length,
        newStart: 1,
        newCount: newLines.length,
        lines: body,
      ),
    ],
    added: newLines.length,
    removed: oldLines.length,
  );
}

class _Op {
  const _Op(this.kind, this.text);

  final String kind;
  final String text;
}

List<_Op> _lcsOps(List<String> oldLines, List<String> newLines) {
  final n = oldLines.length;
  final m = newLines.length;
  final table =
      List<List<int>>.generate(n + 1, (_) => List<int>.filled(m + 1, 0));
  for (var i = n - 1; i >= 0; i--) {
    for (var j = m - 1; j >= 0; j--) {
      if (oldLines[i] == newLines[j]) {
        table[i][j] = table[i + 1][j + 1] + 1;
      } else {
        table[i][j] = table[i + 1][j] >= table[i][j + 1]
            ? table[i + 1][j]
            : table[i][j + 1];
      }
    }
  }
  final ops = <_Op>[];
  var i = 0;
  var j = 0;
  while (i < n && j < m) {
    if (oldLines[i] == newLines[j]) {
      ops.add(_Op(' ', oldLines[i]));
      i++;
      j++;
    } else if (table[i + 1][j] >= table[i][j + 1]) {
      ops.add(_Op('-', oldLines[i]));
      i++;
    } else {
      ops.add(_Op('+', newLines[j]));
      j++;
    }
  }
  while (i < n) {
    ops.add(_Op('-', oldLines[i]));
    i++;
  }
  while (j < m) {
    ops.add(_Op('+', newLines[j]));
    j++;
  }
  return ops;
}
