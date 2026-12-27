import 'dart:async';
import 'dart:convert';
import 'dart:io';

/// Thrown when a network lookup cannot be completed.
class NetworkException implements Exception {
  NetworkException(this.message);

  final String message;

  @override
  String toString() => message;
}

class HttpResult {
  const HttpResult({required this.statusCode, required this.body});

  final int statusCode;
  final String body;

  bool get isSuccess => statusCode >= 200 && statusCode < 300;
}

/// Small JSON-over-HTTP helper with a timeout and an explicit user agent.
class JsonHttpClient {
  JsonHttpClient({this.timeout = const Duration(seconds: 20)})
      : _client = HttpClient()..connectionTimeout = const Duration(seconds: 15);

  final Duration timeout;
  final HttpClient _client;

  static const String userAgent =
      'secure_app/0.3.1 (+https://pub.dev/packages/secure_app)';

  Future<HttpResult> get(Uri uri) => _send('GET', uri);

  Future<HttpResult> post(Uri uri, Object body) =>
      _send('POST', uri, body: jsonEncode(body));

  Future<HttpResult> _send(String method, Uri uri, {String? body}) async {
    try {
      final request = await _client.openUrl(method, uri).timeout(timeout);
      request.headers.set(HttpHeaders.userAgentHeader, userAgent);
      request.headers.set(HttpHeaders.acceptHeader, 'application/json');
      if (body != null) {
        request.headers.contentType = ContentType.json;
        request.add(utf8.encode(body));
      }
      final response = await request.close().timeout(timeout);
      final text =
          await response.transform(utf8.decoder).join().timeout(timeout);
      return HttpResult(statusCode: response.statusCode, body: text);
    } on TimeoutException {
      throw NetworkException('request to $uri timed out');
    } on SocketException catch (error) {
      throw NetworkException('cannot reach $uri: ${error.message}');
    } on HttpException catch (error) {
      throw NetworkException('request to $uri failed: ${error.message}');
    }
  }

  void close() => _client.close(force: true);
}
