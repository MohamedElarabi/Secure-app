import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// One finished command: what ran, what it said, how long it took.
class ProcResult {
  ProcResult({
    required this.executable,
    required this.args,
    required this.exitCode,
    required this.stdoutBytes,
    required this.stderr,
    required this.duration,
    this.timedOut = false,
    this.notExecuted = false,
  });

  final String executable;
  final List<String> args;
  final int exitCode;
  final List<int> stdoutBytes;
  final String stderr;
  final Duration duration;

  /// True when the runner killed the process at its timeout.
  final bool timedOut;

  /// True in a dry run: the command was recorded and never executed.
  final bool notExecuted;

  String get stdout => utf8.decode(stdoutBytes, allowMalformed: true);

  bool get ok => exitCode == 0 && !timedOut;

  String get command => '$executable ${args.join(' ')}'.trim();

  @override
  String toString() => '$command -> $exitCode';
}

/// Every adb, apksigner, keytool and frida call goes through this interface.
///
/// One seam for the whole runtime flow: the engine is unit-testable with a fake
/// runner, and a dry run is the same code with a runner that records instead of
/// executing.
abstract class ProcessRunner {
  Future<ProcResult> run(
    String executable,
    List<String> args, {
    Duration timeout = const Duration(seconds: 30),
  });
}

/// Runs real processes, with a timeout on every one of them.
class SystemProcessRunner implements ProcessRunner {
  SystemProcessRunner({this.verbose = false, this.onCommand});

  /// Print each command before it runs.
  final bool verbose;

  /// Called with every command, for the CLI to print under --verbose.
  final void Function(String command)? onCommand;

  @override
  Future<ProcResult> run(
    String executable,
    List<String> args, {
    Duration timeout = const Duration(seconds: 30),
  }) async {
    final command = '$executable ${args.join(' ')}'.trim();
    onCommand?.call(command);
    if (verbose) stderr.writeln('+ $command');
    final started = DateTime.now();
    try {
      final result = await Process.run(
        executable,
        args,
        stdoutEncoding: null,
        stderrEncoding: utf8,
      ).timeout(timeout);
      return ProcResult(
        executable: executable,
        args: args,
        exitCode: result.exitCode,
        stdoutBytes: (result.stdout as List<int>?) ?? const <int>[],
        stderr: (result.stderr as String?) ?? '',
        duration: DateTime.now().difference(started),
      );
    } on TimeoutException {
      return ProcResult(
        executable: executable,
        args: args,
        exitCode: -1,
        stdoutBytes: const <int>[],
        stderr: 'timed out after ${timeout.inSeconds}s',
        duration: DateTime.now().difference(started),
        timedOut: true,
      );
    } on ProcessException catch (error) {
      return ProcResult(
        executable: executable,
        args: args,
        exitCode: -2,
        stdoutBytes: const <int>[],
        stderr: error.message,
        duration: DateTime.now().difference(started),
      );
    }
  }
}

/// Records every command and executes none of them. This is `--dry-run`.
class RecordingProcessRunner implements ProcessRunner {
  RecordingProcessRunner({this.reason = 'dry run: not executed'});

  final String reason;
  final List<String> commands = <String>[];

  @override
  Future<ProcResult> run(
    String executable,
    List<String> args, {
    Duration timeout = const Duration(seconds: 30),
  }) async {
    final result = ProcResult(
      executable: executable,
      args: args,
      exitCode: 127,
      stdoutBytes: const <int>[],
      stderr: reason,
      duration: Duration.zero,
      notExecuted: true,
    );
    commands.add(result.command);
    return result;
  }
}

/// Answers from a script, for tests.
class ScriptedProcessRunner implements ProcessRunner {
  ScriptedProcessRunner(this.responder);

  /// Receives the command line and returns the result, or null for "no output,
  /// exit 0".
  final ProcResult? Function(String command) responder;

  final List<String> commands = <String>[];

  @override
  Future<ProcResult> run(
    String executable,
    List<String> args, {
    Duration timeout = const Duration(seconds: 30),
  }) async {
    final command = '$executable ${args.join(' ')}'.trim();
    commands.add(command);
    return responder(command) ??
        ProcResult(
          executable: executable,
          args: args,
          exitCode: 0,
          stdoutBytes: const <int>[],
          stderr: '',
          duration: Duration.zero,
        );
  }

  /// Convenience for tests: a result with this stdout and exit code.
  static ProcResult out(String stdout, {int exitCode = 0, List<int>? bytes}) =>
      ProcResult(
        executable: 'fake',
        args: const <String>[],
        exitCode: exitCode,
        stdoutBytes: bytes ?? utf8.encode(stdout),
        stderr: '',
        duration: Duration.zero,
      );
}
