import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

/// A mitmproxy that has been started for the duration of one check.
abstract class MitmProxy {
  /// Starts the proxy on [port] and returns false when it could not start.
  Future<bool> start(int port);

  /// Requests the proxy saw, as `METHOD host/path`, one per line.
  Future<List<String>> requests();

  /// Stops the proxy. Safe to call when it never started.
  Future<void> stop();
}

/// The real thing: `mitmdump` in front of the app, its output parsed for the
/// requests it decrypted.
class MitmDumpProxy implements MitmProxy {
  MitmDumpProxy({this.executable = 'mitmdump'});

  final String executable;
  Process? _process;
  final StringBuffer _output = StringBuffer();

  static final RegExp _request =
      RegExp(r'''\b(GET|POST|PUT|PATCH|DELETE|HEAD)\s+(https?://[^\s]+)''');

  @override
  Future<bool> start(int port) async {
    try {
      final process = await Process.start(
        executable,
        <String>[
          '-q',
          '-p',
          '$port',
          '--flow-detail',
          '1',
          '--set',
          'block_global=false'
        ],
      );
      _process = process;
      process.stdout.transform(utf8.decoder).listen(_output.write);
      process.stderr.transform(utf8.decoder).listen((_) {});
      // mitmdump is ready once it prints its proxy listening line; give it a
      // moment and treat a live process as ready.
      await Future<void>.delayed(const Duration(milliseconds: 600));
      return _process != null;
    } on ProcessException {
      return false;
    }
  }

  @override
  Future<List<String>> requests() async {
    final lines = <String>[];
    for (final line in const LineSplitter().convert(_output.toString())) {
      final match = _request.firstMatch(line);
      if (match == null) continue;
      lines.add('${match.group(1)} ${match.group(2)}');
    }
    return lines;
  }

  @override
  Future<void> stop() async {
    final process = _process;
    _process = null;
    if (process == null) return;
    process.kill(ProcessSignal.sigterm);
    try {
      await process.exitCode.timeout(const Duration(seconds: 5));
    } on TimeoutException {
      process.kill(ProcessSignal.sigkill);
    }
  }
}

/// mitmproxy's CA, and the Android name it has to be pushed under.
class MitmCertificate {
  const MitmCertificate({required this.pemPath, required this.hash});

  final String pemPath;
  final String hash;

  String get androidFileName => '$hash.0';

  /// `~/.mitmproxy/mitmproxy-ca-cert.pem`, which mitmproxy writes on first run.
  static String defaultPemPath() {
    final home = Platform.environment['HOME'] ??
        Platform.environment['USERPROFILE'] ??
        '';
    return p.join(home, '.mitmproxy', 'mitmproxy-ca-cert.pem');
  }
}
