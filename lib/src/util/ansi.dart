/// ANSI escapes used by the console reporter.
class Ansi {
  const Ansi._();

  static const String reset = '\u001b[0m';
  static const String bold = '\u001b[1m';
  static const String dim = '\u001b[2m';
  static const String red = '\u001b[31m';
  static const String green = '\u001b[32m';
  static const String yellow = '\u001b[33m';
  static const String blue = '\u001b[34m';
  static const String magenta = '\u001b[35m';
  static const String cyan = '\u001b[36m';
  static const String grey = '\u001b[90m';

  /// Wraps [text] in [code] when [enabled], otherwise returns it unchanged.
  static String paint(String text, String code, {required bool enabled}) =>
      enabled ? '$code$text$reset' : text;

  /// Drops every ANSI escape, used when output is not a terminal.
  static String strip(String text) =>
      text.replaceAll(RegExp(r'\u001b\[[0-9;]*m'), '');

  /// Visible length of a string, ignoring ANSI escapes.
  static int visibleLength(String text) => strip(text).runes.length;
}
