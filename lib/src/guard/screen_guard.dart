import 'guard_client.dart';

/// FLAG_SECURE on Android, a cover on iOS, and screenshot notifications.
///
/// `enable` and `disable` are idempotent: calling them twice in a row issues
/// one platform call, so a screen can enable protection in `initState` and in
/// `didChangeDependencies` without paying for it twice.
class ScreenGuard {
  ScreenGuard({required GuardClient client, this.coverOnBackground = true})
      : _client = client;

  final GuardClient _client;

  /// On iOS the app switcher snapshot is covered while the app is inactive.
  final bool coverOnBackground;

  bool _enabled = false;
  int platformCalls = 0;

  /// True once [enable] succeeded and [disable] has not been called since.
  bool get isEnabled => _enabled;

  Future<void> enable() async {
    if (_enabled) return;
    await _client.setSecureScreen(true);
    _enabled = true;
    platformCalls++;
  }

  Future<void> disable() async {
    if (!_enabled) return;
    await _client.setSecureScreen(false);
    _enabled = false;
    platformCalls++;
  }

  /// Screenshot notifications. On Android this is a MediaStore observer or the
  /// API 34 callback, on iOS `UIApplication.userDidTakeScreenshotNotification`.
  Stream<ScreenshotEvent> get onScreenshot => _client.screenshots;

  /// True while another app's window is drawn over ours, false when it is
  /// gone. Android only; a client that cannot answer emits nothing.
  Stream<bool> get onObscured {
    final client = _client;
    if (client is ObscuredAware) {
      return (client as ObscuredAware).obscured;
    }
    return const Stream<bool>.empty();
  }

  /// Screen recording or mirroring. Null when the platform cannot say: Android
  /// has no supported API for it, so it returns null there.
  Future<bool?> isScreenCaptured() => _client.isScreenCaptured();
}
