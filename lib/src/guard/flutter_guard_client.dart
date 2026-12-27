import 'package:flutter/services.dart';

import 'guard_client.dart';

/// The only place the guard API touches Flutter.
class FlutterGuardClient implements GuardClient {
  FlutterGuardClient({
    MethodChannel? methodChannel,
    EventChannel? eventChannel,
  })  : _methods = methodChannel ?? const MethodChannel(methodChannelName),
        _events = eventChannel ?? const EventChannel(eventChannelName);

  static const String methodChannelName = 'secure_app/guard';
  static const String eventChannelName = 'secure_app/guard/screenshots';

  final MethodChannel _methods;
  final EventChannel _events;

  @override
  Future<bool> get available async {
    try {
      final result = await _methods.invokeMethod<bool>('isAvailable');
      return result ?? false;
    } on MissingPluginException {
      return false;
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<bool?> nativeVpnActive() async {
    try {
      final answer = await _methods.invokeMethod<Object?>('vpnActive');
      return answer is bool ? answer : null;
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  @override
  Future<List<IntegritySignal>> nativeIntegritySignals() async {
    try {
      final raw =
          await _methods.invokeMethod<List<Object?>>('integritySignals');
      if (raw == null) return const <IntegritySignal>[];
      final signals = <IntegritySignal>[];
      for (final item in raw) {
        if (item is! Map) continue;
        final name = item['name']?.toString();
        if (name == null || name.isEmpty) continue;
        signals.add(IntegritySignal(
          name: name,
          source: item['source']?.toString() ?? 'native',
          detail: item['detail']?.toString() ?? '',
        ));
      }
      return signals;
    } on MissingPluginException catch (error) {
      throw GuardUnavailable(
          error.message ?? 'the secure_app plugin is not registered');
    }
  }

  @override
  Future<void> setSecureScreen(bool enabled) async {
    try {
      await _methods.invokeMethod<void>(
          'setSecureScreen', <String, Object?>{'enabled': enabled});
    } on MissingPluginException catch (error) {
      throw GuardUnavailable(
          error.message ?? 'the secure_app plugin is not registered');
    }
  }

  @override
  Future<bool?> isScreenCaptured() async {
    try {
      return await _methods.invokeMethod<bool>('isScreenCaptured');
    } on MissingPluginException {
      return null;
    } on PlatformException {
      return null;
    }
  }

  @override
  Stream<ScreenshotEvent> get screenshots => _events
      .receiveBroadcastStream()
      .map(ScreenshotEvent.fromPlatform)
      .where((event) => event != null)
      .cast<ScreenshotEvent>();
}
