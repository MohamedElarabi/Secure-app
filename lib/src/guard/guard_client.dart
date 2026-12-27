/// The seam between the guard API and the platform.
///
/// Nothing here imports Flutter: the pure logic of the logger, the integrity
/// checks and the screen guard runs and is tested without a Flutter binding,
/// and [FlutterGuardClient] is the one implementation that talks to the native
/// plugin.
library;

/// One signal that fired, and where it came from.
class IntegritySignal {
  const IntegritySignal(
      {required this.name, required this.source, this.detail = ''});

  /// Stable id, e.g. `su-binary`, `magisk-package`, `cydia-url-scheme`.
  final String name;

  /// `dart`, `android` or `ios`.
  final String source;

  final String detail;

  Map<String, Object?> toJson() =>
      <String, Object?>{'name': name, 'source': source, 'detail': detail};

  @override
  String toString() => '$name ($source)${detail.isEmpty ? '' : ': $detail'}';
}

/// What the device looks like, and what said so.
class DeviceIntegrityResult {
  const DeviceIntegrityResult({
    required this.compromised,
    required this.signals,
    required this.sources,
    required this.unavailable,
  });

  /// True when at least one signal fired.
  final bool compromised;

  final List<IntegritySignal> signals;

  /// Sources that answered: `dart`, `android`, `ios`.
  final List<String> sources;

  /// Sources that could not answer, with the reason. A channel that is not
  /// registered is reported here rather than read as a clean result.
  final List<String> unavailable;

  static const DeviceIntegrityResult clean = DeviceIntegrityResult(
    compromised: false,
    signals: <IntegritySignal>[],
    sources: <String>[],
    unavailable: <String>[],
  );

  /// One line a log can carry.
  ///
  /// A clean result says so in words: "no signals" alone reads like the check
  /// failed, which is the opposite of what it means when every source answered.
  String get summary {
    if (compromised) {
      return 'compromised: ${signals.map((signal) => signal.name).join(', ')}';
    }
    if (unavailable.isNotEmpty) {
      return 'not fully checked, no signals: ${unavailable.join('; ')}';
    }
    final answered = sources.isEmpty ? 'no source' : sources.join(', ');
    return 'no signals, the device looks clean (answered: $answered)';
  }

  Map<String, Object?> toJson() => <String, Object?>{
        'compromised': compromised,
        'signals': signals.map((signal) => signal.toJson()).toList(),
        'sources': sources,
        'unavailable': unavailable,
      };
}

/// One screenshot event from the platform.
class ScreenshotEvent {
  const ScreenshotEvent({required this.type, this.detail});

  /// `screenshot` today; kept open for `screen-recording` later.
  final String type;

  final String? detail;

  Map<String, Object?> toJson() =>
      <String, Object?>{'type': type, if (detail != null) 'detail': detail};

  static ScreenshotEvent? fromPlatform(Object? value) {
    if (value is! Map) return null;
    final type = value['type']?.toString();
    if (type == null || type.isEmpty) return null;
    return ScreenshotEvent(type: type, detail: value['detail']?.toString());
  }
}

/// What the guard API needs from the platform.
abstract class GuardClient {
  /// Signals the native side found. Throws [GuardUnavailable] when the plugin
  /// is not registered in this app.
  Future<List<IntegritySignal>> nativeIntegritySignals();

  /// True when the platform reports the active connection as a VPN. Null when
  /// the platform cannot answer, which must never be read as "no VPN".
  Future<bool?> nativeVpnActive();

  /// Turns the secure-screen flag on or off. Idempotent.
  Future<void> setSecureScreen(bool enabled);

  /// Whether the screen is being recorded or mirrored, where the platform can
  /// say. Null when it cannot.
  Future<bool?> isScreenCaptured();

  /// Screenshot notifications.
  Stream<ScreenshotEvent> get screenshots;

  /// True when the native side is reachable.
  Future<bool> get available;
}

/// Thrown when the native plugin is not registered, which is what happens in a
/// unit test or in an app that only uses the Dart half.
class GuardUnavailable implements Exception {
  const GuardUnavailable(this.message);

  final String message;

  @override
  String toString() => 'GuardUnavailable: $message';
}
