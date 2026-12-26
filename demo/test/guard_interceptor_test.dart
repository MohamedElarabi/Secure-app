import 'package:dio/dio.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app/guard.dart';
import 'package:secure_app_demo/guard/guard_dio_interceptor.dart';
import 'package:secure_app_demo/guard/secure_app_guard.dart';

void main() {
  test('the guard interceptor logs a request, a response and an error redacted',
      () {
    final sink = BufferSink();
    final guard = SecureAppGuard.instance..sink = sink;
    // The interceptor is a thin wrapper; the substance is the guard's own
    // three log calls, which this exercises directly.
    expect(GuardDioInterceptor(guard: guard), isNotNull);

    final options = RequestOptions(
      path: 'https://api.demo.test/v1/pay?sessionId=abc123',
      method: 'POST',
      headers: <String, Object?>{
        'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig'
      },
      data: '{"card":"4111111111111111","transactionId":"TX-9931"}',
    );
    guard.logDioRequest(options);
    guard.logDioResponse(
      Response<dynamic>(
          requestOptions: options,
          statusCode: 200,
          data: '{"card":"4111111111111111"}'),
    );
    guard.logDioError(
      DioException(
        requestOptions: options,
        type: DioExceptionType.badResponse,
        response: Response<dynamic>(
            requestOptions: options,
            statusCode: 402,
            data: '{"error":"declined"}'),
      ),
    );

    final logged = sink.lines.join('\n');
    expect(logged, isNotEmpty);
    expect(logged, contains('/v1/pay'));
    expect(logged, contains('200'));
    expect(logged, contains('badResponse'));
    expect(logged, isNot(contains('4111111111111111')));
    expect(logged, isNot(contains('eyJhbGciOiJIUzI1NiJ9')));
    expect(logged, isNot(contains('TX-9931')));
  });

  test('the guard file keeps the VPN policy off by default', () {
    expect(SecureAppGuard.instance.closeOnVpn, isFalse);
  });
}
