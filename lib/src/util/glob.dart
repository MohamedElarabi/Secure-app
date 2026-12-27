/// Minimal glob matcher for path patterns in `secure_app.yaml`.
///
/// Supports `*` (within one path segment), `?` (one character), `**` (any
/// number of segments) and `**/` (zero or more leading segments).
class Glob {
  const Glob._();

  static bool matches(String pattern, String path) {
    final normalizedPattern = pattern.replaceAll('\\', '/').trim();
    final normalizedPath = path.replaceAll('\\', '/');
    if (normalizedPattern.isEmpty) return false;
    final regex = _compile(normalizedPattern);
    return regex.hasMatch(normalizedPath);
  }

  static bool matchesAny(Iterable<String> patterns, String path) =>
      patterns.any((pattern) => matches(pattern, path));

  static RegExp _compile(String pattern) {
    final buffer = StringBuffer('^');
    var index = 0;
    while (index < pattern.length) {
      final char = pattern[index];
      if (char == '*') {
        final isDouble =
            index + 1 < pattern.length && pattern[index + 1] == '*';
        if (isDouble) {
          final followedBySlash =
              index + 2 < pattern.length && pattern[index + 2] == '/';
          if (followedBySlash) {
            buffer.write('(?:[^/]+/)*');
            index += 3;
            continue;
          }
          buffer.write('.*');
          index += 2;
          continue;
        }
        buffer.write('[^/]*');
        index += 1;
        continue;
      }
      if (char == '?') {
        buffer.write('[^/]');
        index += 1;
        continue;
      }
      buffer.write(RegExp.escape(char));
      index += 1;
    }
    buffer.write(r'$');
    return RegExp(buffer.toString());
  }
}
