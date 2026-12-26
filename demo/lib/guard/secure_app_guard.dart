import 'package:dio/dio.dart';
import 'package:secure_app/guard.dart';

/// One place where the app talks to the guard library.
///
/// Built on the package's `guard.dart` exports only: redacting logs, a
/// root/jailbreak verdict, VPN awareness, and screen protection. Copy this file
/// into an app and change the tag, the extra sensitive keys and the VPN policy.
class SecureAppGuard {
  SecureAppGuard._();

  static final SecureAppGuard instance = SecureAppGuard._();

  /// Product decision, not a security one.
  ///
  /// false: a VPN is logged and exposed through [checkVpn], and the app keeps
  ///        working. Most users on a VPN are ordinary users.
  /// true:  the app closes when a VPN is detected, the way it does on a rooted
  ///        device. Set it before [start] runs.
  bool closeOnVpn = false;

  /// Replaced in tests so nothing is printed.
  LogSink? sink;

  /// Built on each read, so a hot reload picks up newly added sensitive keys.
  SecureLogger get logger => SecureLogger(
        tag: 'demo',
        sink: sink ?? const DeveloperSink(),
        redactor: Redactor(
          sensitiveKeys: <String>[
            ...Redactor.defaultSensitiveKeys,
            'onetimeCode',
            'transactionId',
            'transactionReference',
            'sessionId',
            'vcnId',
            'walletId',
          ],
        ),
      );

  final GuardClient client = defaultGuardClient();
  late final DeviceIntegrity integrity = DeviceIntegrity(client: client);
  late final ScreenGuard screen = ScreenGuard(client: client);

  Future<DeviceIntegrityResult> checkDevice() => integrity.isCompromised();

  Future<DeviceIntegrityResult> checkVpn() => integrity.isVpnActive();

  /// Runs the checks an app should run once at launch.
  ///
  /// Returns false when the app should stop: a compromised device, or a VPN
  /// when [closeOnVpn] is set.
  Future<bool> start() async {
    final device = await checkDevice();
    logger.info('integrity: ${device.summary}');
    if (device.compromised) return false;

    final vpn = await checkVpn();
    logger.info('vpn: ${vpn.summary}');
    if (vpn.compromised && closeOnVpn) return false;
    return true;
  }

  // ------------------------------------------------------------ dio logging

  void logDioRequest(RequestOptions options) {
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
  }

  void logDioResponse(Response<dynamic> response) {
    logger.log('< ${response.statusCode} ${response.requestOptions.uri.path}',
        level: LogLevel.info);
    final data = response.data;
    if (data != null) {
      logger.logBody(data is String ? data : data.toString(),
          message: '< body');
    }
  }

  void logDioError(DioException error) {
    logger.log(
      '< ${error.type.name} ${error.requestOptions.uri.path}',
      level: LogLevel.warn,
      data: <String, Object?>{'status': error.response?.statusCode},
    );
    final data = error.response?.data;
    if (data != null) {
      logger.logBody(data is String ? data : data.toString(),
          message: '< error body');
    }
  }
}
