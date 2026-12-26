import 'package:dio/dio.dart';
import 'package:secure_app/guard.dart';

/// A dio interceptor that writes every request and response through
/// [SecureLogger].
///
/// This is the pattern the package README documents: the URL goes through
/// `logUrl`, the headers through `logHeaders`, the body through `logBody`, so
/// the redactor sees each shape and the sink never receives a raw token.
class SecureDioLogger extends Interceptor {
  SecureDioLogger({SecureLogger? logger})
      : logger = logger ?? SecureLogger(tag: 'dio');

  final SecureLogger logger;

  @override
  void onRequest(RequestOptions options, RequestInterceptorHandler handler) {
    logger.logUrl(options.uri, message: '> ${options.method}');
    logger.logHeaders(
      options.headers.map((key, value) => MapEntry(key, '$value')),
      message: '> headers',
    );
    final data = options.data;
    if (data != null) {
      logger.logBody(data is String ? data : data.toString(),
          message: '> body');
    }
    handler.next(options);
  }

  @override
  void onResponse(
      Response<dynamic> response, ResponseInterceptorHandler handler) {
    logger.log(' < ${response.statusCode} ${response.requestOptions.uri.path}',
        level: LogLevel.info);
    final data = response.data;
    if (data != null) {
      logger.logBody(data is String ? data : data.toString(),
          message: '< body');
    }
    handler.next(response);
  }

  @override
  void onError(DioException err, ErrorInterceptorHandler handler) {
    logger.error('request failed: ${err.type}', error: err.message);
    handler.next(err);
  }
}
