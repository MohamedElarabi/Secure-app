import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// What a server actually presented on a TLS connection.
class TlsChain {
  const TlsChain(
      {required this.certificates, required this.complete, this.error});

  const TlsChain.failed(this.error)
      : certificates = const <List<int>>[],
        complete = false;

  /// DER certificates, leaf first, in the order the server sent them.
  final List<List<int>> certificates;

  /// True when the whole chain the server sent was read. A leaf-only read
  /// cannot rule out a pin written for an intermediate certificate.
  final bool complete;

  final String? error;

  bool get ok => error == null && certificates.isNotEmpty;
}

/// Opens a TLS connection to a host and returns the certificates it presents.
abstract class TlsProbe {
  Future<TlsChain> fetch(String host, int port);
}

/// Uses the `openssl` command when it is installed, because it reports every
/// certificate the server sends. Falls back to Dart's own TLS client, which
/// exposes only the leaf.
class SystemTlsProbe implements TlsProbe {
  const SystemTlsProbe({this.timeout = const Duration(seconds: 12)});

  final Duration timeout;

  @override
  Future<TlsChain> fetch(String host, int port) async {
    final viaOpenssl = await _openssl(host, port);
    if (viaOpenssl != null) return viaOpenssl;
    return _dart(host, port);
  }

  Future<TlsChain?> _openssl(String host, int port) async {
    ProcessResult result;
    try {
      result = await Process.run(
        'openssl',
        <String>[
          's_client',
          '-showcerts',
          '-servername',
          host,
          '-connect',
          '$host:$port',
        ],
        stdoutEncoding: utf8,
        stderrEncoding: utf8,
      ).timeout(timeout);
    } on ProcessException {
      return null; // openssl is not installed; fall back to dart:io.
    } on TimeoutException {
      return const TlsChain.failed('the TLS handshake timed out');
    }
    final certificates = _pemCertificates(result.stdout.toString());
    if (certificates.isEmpty) {
      final stderr = result.stderr.toString().trim();
      return TlsChain.failed(stderr.isEmpty
          ? 'no certificate was returned by $host:$port'
          : 'no certificate was returned by $host:$port: ${_firstLine(stderr)}');
    }
    return TlsChain(certificates: certificates, complete: true);
  }

  Future<TlsChain> _dart(String host, int port) async {
    try {
      final socket = await SecureSocket.connect(
        host,
        port,
        onBadCertificate: (_) => true,
        timeout: timeout,
      );
      final certificate = socket.peerCertificate;
      await socket.close();
      if (certificate == null) {
        return const TlsChain.failed('the server presented no certificate');
      }
      return TlsChain(
          certificates: <List<int>>[certificate.der], complete: false);
    } on SocketException catch (error) {
      return TlsChain.failed(
          'cannot reach $host:$port: ${_firstLine(error.message)}');
    } on HandshakeException catch (error) {
      return TlsChain.failed(
          'the TLS handshake failed: ${_firstLine(error.message)}');
    } on TimeoutException {
      return const TlsChain.failed('the TLS handshake timed out');
    }
  }

  static List<List<int>> _pemCertificates(String output) {
    final certificates = <List<int>>[];
    const begin = '-----BEGIN CERTIFICATE-----';
    const end = '-----END CERTIFICATE-----';
    var cursor = 0;
    while (true) {
      final start = output.indexOf(begin, cursor);
      if (start < 0) break;
      final stop = output.indexOf(end, start);
      if (stop < 0) break;
      final body = output
          .substring(start + begin.length, stop)
          .replaceAll(RegExp(r'\s'), '');
      cursor = stop + end.length;
      try {
        certificates.add(base64.decode(body));
      } on FormatException {
        continue;
      }
    }
    return certificates;
  }

  static String _firstLine(String value) {
    final line = value.split('\n').first.trim();
    return line.length > 160 ? line.substring(0, 159) : line;
  }
}
