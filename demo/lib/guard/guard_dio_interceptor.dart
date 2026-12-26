import 'package:dio/dio.dart';

import 'secure_app_guard.dart';

/// A dio interceptor that sends every request, response and error through
/// [SecureAppGuard], so the redactor sees each shape before a sink does.
///
/// ```dart
/// final dio = Dio()..interceptors.add(GuardDioInterceptor());
/// ```
class GuardDioInterceptor extends Interceptor {
  GuardDioInterceptor({SecureAppGuard? guard})
      : guard = guard ?? SecureAppGuard.instance;

  final SecureAppGuard guard;

  @override
  void onRequest(RequestOptions options, RequestInterceptorHandler handler) {
    guard.logDioRequest(options);
    handler.next(options);
  }

  @override
  void onResponse(
      Response<dynamic> response, ResponseInterceptorHandler handler) {
    guard.logDioResponse(response);
    handler.next(response);
  }

  @override
  void onError(DioException err, ErrorInterceptorHandler handler) {
    guard.logDioError(err);
    handler.next(err);
  }
}
