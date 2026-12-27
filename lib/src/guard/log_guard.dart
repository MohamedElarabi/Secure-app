import 'dart:async';

import 'package:flutter/foundation.dart';

import '../../redact.dart';

/// One line that arrived with something in it that must not be written.
///
/// The raw line is deliberately not kept: a leak record that repeats the secret
/// would leak it again through a failure message, a crash report or a test log.
/// [redacted] is what was actually written, and it is safe to print.
class RedactionLeak {
  const RedactionLeak({
    required this.source,
    required this.labels,
    required this.redacted,
    required this.time,
  });

  /// Where the line came from: `print`, `debugPrint`, or your own call to
  /// [LogGuard.handle].
  final String source;

  /// What was recognised in the line, such as `card number` or `private key`.
  final List<String> labels;

  /// The line as it was written, after masking.
  final String redacted;

  final DateTime time;

  /// A sentence that names what leaked without repeating it.
  String get summary {
    final what = labels.toSet().join(', ');
    return '$source carried $what and was written as: $redacted';
  }

  @override
  String toString() => 'RedactionLeak($summary)';
}

/// Thrown by a [LogGuard] in strict mode when a line had to be masked.
///
/// In development this is what turns "the logger quietly fixed it" into a
/// failing test or a stopped debug session. It never throws in a release build.
class StrictRedactionException implements Exception {
  const StrictRedactionException(this.leak);

  final RedactionLeak leak;

  @override
  String toString() => 'StrictRedactionException: ${leak.summary}';
}

/// Keeps stray output out of the logs, and fails loudly in development when
/// something would have leaked.
///
/// [SecureLogger] only covers what you send through it. The lines that actually
/// leak are the other ones: a `print` in a hurry, a `debugPrint` inside a
/// widget, a package that logs a whole response. This guard covers those two
/// channels.
///
/// ```dart
/// void main() {
///   final guard = LogGuard(strict: !kReleaseMode);
///   guard.installDebugPrint();
///   guard.run(() => runApp(const App()));
/// }
/// ```
///
/// `print` is captured with a zone, so it has to wrap the code that prints.
/// `debugPrint` is replaced outright, so it applies to the whole isolate.
class LogGuard {
  LogGuard({
    Redactor? redactor,
    this.strict = false,
    this.capturePrint = true,
    this.silenceDebugPrintInRelease = true,
    this.onLeak,
    bool Function()? isRelease,
  })  : redactor = redactor ?? Redactor(),
        _isRelease = isRelease ?? _defaultIsRelease;

  final Redactor redactor;

  /// Throw [StrictRedactionException] when a line had to be masked. Only while
  /// asserts are enabled, which is development and tests; a release build never
  /// throws from a log call.
  final bool strict;

  /// Wrap `print` in a zone. Set it to false when you only want `debugPrint`.
  final bool capturePrint;

  /// Drop `debugPrint` output entirely in a release build, instead of printing
  /// it. This is the Flutter default for a release build too; the flag exists
  /// because it is worth being explicit about.
  final bool silenceDebugPrintInRelease;

  /// Called for every line that had to be masked, before anything is thrown.
  final void Function(RedactionLeak leak)? onLeak;

  /// Whether this process is a release build. Injectable so the release
  /// behaviour can be tested; a test runs in debug mode and cannot flip it.
  final bool Function() _isRelease;

  static bool _defaultIsRelease() => kReleaseMode;

  /// True when this guard treats the build as a release build.
  bool get isReleaseBuild => _isRelease();

  final List<RedactionLeak> _leaks = <RedactionLeak>[];

  /// Every leak seen since the last [clearLeaks], newest last.
  List<RedactionLeak> get leaks => List<RedactionLeak>.unmodifiable(_leaks);

  void clearLeaks() => _leaks.clear();

  /// Throws when anything leaked. Meant for a test's tear-down:
  ///
  /// ```dart
  /// addTearDown(guard.assertNoLeaks);
  /// ```
  void assertNoLeaks() {
    if (_leaks.isEmpty) return;
    throw StrictRedactionException(_leaks.first);
  }

  /// True while asserts are enabled. The strict mode can only fail here.
  static bool get assertsEnabled {
    var enabled = false;
    assert(() {
      enabled = true;
      return true;
    }());
    return enabled;
  }

  /// Runs [body] in a zone whose `print` is redacted.
  R run<R>(R Function() body) {
    if (!capturePrint) return body();
    return runZoned(body, zoneSpecification: _specification());
  }

  /// Runs an async [body] in the same zone. Await it: the zone ends when the
  /// future completes, and anything printed after that is no longer captured.
  Future<R> runAsync<R>(Future<R> Function() body) {
    if (!capturePrint) return body();
    return runZoned(body, zoneSpecification: _specification());
  }

  ZoneSpecification _specification() => ZoneSpecification(
        print: (self, parent, zone, line) {
          final out = handle('print', line);
          if (out != null) parent.print(zone, out);
        },
      );

  /// Redacts one line, records a leak when it had to change, and returns what
  /// should be written. Returns null when the line must not be written at all.
  ///
  /// Call it directly to cover a channel of your own, such as a sink that
  /// writes to a file.
  String? handle(String source, String line) {
    final redacted = redactor.redactText(line);
    if (redacted == line) return line;
    final leak = RedactionLeak(
      source: source,
      labels: redactor
          .scan(line)
          .map((match) => match.label)
          .toList(growable: false),
      redacted: redacted,
      time: DateTime.now(),
    );
    _leaks.add(leak);
    onLeak?.call(leak);
    if (strict && assertsEnabled && !_isRelease()) {
      throw StrictRedactionException(leak);
    }
    return redacted;
  }

  // `debugPrint` is a single top-level callback, so the override is process
  // wide: the last guard to install wins, and the original is restored once.
  static DebugPrintCallback? _originalDebugPrint;
  static LogGuard? _debugPrintGuard;

  /// True while this process is using the guard's `debugPrint`.
  static bool get debugPrintInstalled => _originalDebugPrint != null;

  /// Replaces `debugPrint`: redacted in development, silent in a release build.
  void installDebugPrint() {
    if (_originalDebugPrint == null) {
      _originalDebugPrint = debugPrint;
      debugPrint = _debugPrintHook;
    }
    _debugPrintGuard = this;
  }

  /// Puts the original `debugPrint` back.
  static void restoreDebugPrint() {
    final original = _originalDebugPrint;
    if (original != null) debugPrint = original;
    _originalDebugPrint = null;
    _debugPrintGuard = null;
  }

  static void _debugPrintHook(String? message, {int? wrapWidth}) {
    if (message == null) return;
    final guard = _debugPrintGuard;
    final original = _originalDebugPrint;
    if (guard == null || original == null) return;
    if (guard.silenceDebugPrintInRelease && guard.isReleaseBuild) return;
    final out = guard.handle('debugPrint', message);
    if (out != null) original(out, wrapWidth: wrapWidth);
  }
}
