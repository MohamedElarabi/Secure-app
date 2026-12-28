import 'dart:async';

// The pure half of the guard library. `package:secure_app/guard.dart` imports
// Flutter, so these tests import the implementation libraries directly and run
// under plain `dart test`. The channel and public API tests live in
// test_flutter/ and run under `flutter test`.
import 'package:secure_app/src/guard/guard_client.dart';
import 'package:secure_app/src/guard/integrity.dart';
import 'package:secure_app/src/guard/screen_guard.dart';
import 'package:secure_app/src/guard/secure_logger.dart';
import 'package:test/test.dart';

/// A client that answers from memory, so the guard logic is tested without a
/// Flutter binding.
class FakeGuardClient implements GuardClient {
  FakeGuardClient({
    this.signals = const <IntegritySignal>[],
    this.isAvailable = true,
    this.captured,
    this.throwUnavailable = false,
    this.vpn,
  });

  List<IntegritySignal> signals;
  bool isAvailable;
  bool? captured;
  bool throwUnavailable;
  bool? vpn;

  final List<bool> secureScreenCalls = <bool>[];
  final StreamController<ScreenshotEvent> controller =
      StreamController<ScreenshotEvent>.broadcast();
  int integrityCalls = 0;

  @override
  Future<bool> get available => Future<bool>.value(isAvailable);

  @override
  Future<List<IntegritySignal>> nativeIntegritySignals() async {
    integrityCalls++;
    if (throwUnavailable) throw const GuardUnavailable('not registered');
    return signals;
  }

  @override
  Future<bool?> nativeVpnActive() async => vpn;

  @override
  Future<void> setSecureScreen(bool enabled) async =>
      secureScreenCalls.add(enabled);

  @override
  Future<bool?> isScreenCaptured() async => captured;

  @override
  Stream<ScreenshotEvent> get screenshots => controller.stream;
}

void main() {
  group('developer options and USB debugging', () {
    IntegritySignal adb() => const IntegritySignal(
        name: 'usb-debugging',
        source: 'android',
        detail: 'Settings.Global.ADB_ENABLED is 1: USB debugging is on');
    IntegritySignal devOptions() => const IntegritySignal(
        name: 'developer-options',
        source: 'android',
        detail: 'Settings.Global.DEVELOPMENT_SETTINGS_ENABLED is 1');

    test('both are reported, and neither makes the device compromised',
        () async {
      final integrity = DeviceIntegrity(
        client: FakeGuardClient(signals: <IntegritySignal>[
          adb(),
          devOptions(),
        ]),
        probe: const DartIntegrityProbe(pathExists: _never),
      );
      final result = await integrity.isCompromised();

      expect(result.signals.map((signal) => signal.name),
          <String>['usb-debugging', 'developer-options']);
      expect(result.usbDebugging, isTrue);
      expect(result.developerOptions, isTrue);
      expect(result.compromised, isFalse,
          reason: 'a development phone is not a compromised phone');
      expect(result.summary, contains('usb-debugging'));
      expect(result.summary, isNot(contains('looks clean')));
    });

    test('the two are told apart', () async {
      final integrity = DeviceIntegrity(
        client: FakeGuardClient(signals: <IntegritySignal>[devOptions()]),
        probe: const DartIntegrityProbe(pathExists: _never),
      );
      final result = await integrity.isCompromised();

      expect(result.developerOptions, isTrue);
      expect(result.usbDebugging, isFalse);
      expect(result.compromised, isFalse);
    });

    test('a real signal still compromises a device that has them on', () async {
      final integrity = DeviceIntegrity(
        client: FakeGuardClient(signals: <IntegritySignal>[
          adb(),
          const IntegritySignal(
              name: 'su-path', source: 'android', detail: '/system/xbin/su'),
        ]),
        probe: const DartIntegrityProbe(pathExists: _never),
      );
      final result = await integrity.isCompromised();

      expect(result.compromised, isTrue);
      expect(result.summary, contains('su-path'));
    });

    test('an iOS result carries neither', () async {
      final integrity = DeviceIntegrity(
        client: FakeGuardClient(signals: <IntegritySignal>[
          const IntegritySignal(
              name: 'jailbreak-path', source: 'ios', detail: '/bin/bash'),
        ]),
        probe: const DartIntegrityProbe(pathExists: _never),
      );
      final result = await integrity.isCompromised();

      expect(result.usbDebugging, isFalse);
      expect(result.developerOptions, isFalse);
      expect(result.compromised, isTrue);
    });
  });

  group('VPN awareness', () {
    test('a VPN transport from the platform is a signal, not a bool', () async {
      final integrity = DeviceIntegrity(client: FakeGuardClient(vpn: true));
      final result = await integrity.isVpnActive();
      expect(result.compromised, isTrue);
      expect(result.signals.map((signal) => signal.name),
          contains('vpn-transport'));
      expect(result.sources, contains('native'));
      expect(result.summary, contains('compromised'));
    });

    test('a platform that cannot answer is unavailable, never a clean no',
        () async {
      final integrity = DeviceIntegrity(client: FakeGuardClient(vpn: null));
      final result = await integrity.isVpnActive();
      expect(result.compromised, isFalse);
      expect(
          result.unavailable.any((line) => line.contains('could not answer')),
          isTrue);
      expect(result.summary, contains('not fully checked'));
    });

    test('no VPN and an answering platform is a clean result', () async {
      final integrity = DeviceIntegrity(client: FakeGuardClient(vpn: false));
      final result = await integrity.isVpnActive();
      expect(result.compromised, isFalse);
      expect(result.sources, contains('native'));
      expect(result.unavailable, isEmpty);
    });

    test('without a client the Dart side still answers', () async {
      final integrity = DeviceIntegrity();
      final result = await integrity.isVpnActive();
      expect(result.sources, contains('dart'));
      expect(result.compromised, isFalse);
    });
  });

  group('SecureLogger', () {
    test(
        'redacts headers, bodies, urls and free text before the sink sees them',
        () {
      final sink = BufferSink();
      final logger = SecureLogger(tag: 'pay', sink: sink);

      logger.logHeaders(<String, String>{
        'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln',
        'X-Api-Key': 'AIzaSyB9xQ2mK7pLr4TvW8nZc3FdGh1Jk6MnO0S',
        'content-type': 'application/json',
      });
      logger.logBody(
          '{"card":"4111111111111111","order":"ORD-9931","email":"a@b.test"}');
      logger.logUrl(
          Uri.parse('https://api.test/v1/pay?access_token=abc123&page=2'));
      logger.info('charged 4111111111111111 for a@b.test');

      final all = sink.lines.join('\n');
      expect(all, isNot(contains('4111111111111111')));
      expect(all, isNot(contains('AIzaSyB9x')));
      expect(all, isNot(contains('abc123')));
      expect(all, isNot(contains('a@b.test')));
      expect(all, isNot(contains('eyJhbGci')));
      expect(all, contains('ORD-9931'));
      expect(all, contains('page=2'));
    });

    test('redacts a data map by key and by pattern', () {
      final sink = BufferSink();
      final logger = SecureLogger(sink: sink);
      logger.warn('login', data: <String, Object?>{
        'password': 'Sup3rS3cret',
        'note': 'card 4111111111111111',
        'order': 'ORD-1',
        'count': 3,
      });
      final record = sink.records.single;
      expect(record.data['password'], '********');
      expect(record.data['note'], isNot(contains('4111')));
      expect(record.data['order'], 'ORD-1');
      expect(record.data['count'], 3);
      expect(record.level, LogLevel.warn);
    });

    test('redacts an error string too', () {
      final sink = BufferSink();
      SecureLogger(sink: sink)
          .error('failed', error: StateError('token=abc123def456'));
      expect(sink.records.single.error, isNot(contains('abc123def456')));
    });

    test('a custom sink receives every level above the minimum', () {
      final sink = BufferSink();
      final logger = SecureLogger(sink: sink, minimumLevel: LogLevel.warn);
      logger.debug('a');
      logger.info('b');
      logger.warn('c');
      logger.error('d');
      expect(sink.records.map((record) => record.message), <String>['c', 'd']);
    });

    test('the tag travels with the record', () {
      final sink = BufferSink();
      SecureLogger(tag: 'checkout', sink: sink).info('started');
      expect(sink.records.single.tag, 'checkout');
      expect(sink.records.single.format(), contains('[checkout]'));
    });

    test('a record formats with level and message', () {
      final sink = BufferSink();
      SecureLogger(sink: sink).info('hello');
      expect(sink.records.single.format(), contains('INFO'));
      expect(sink.records.single.format(), contains('hello'));
    });
  });

  group('DeviceIntegrity', () {
    test('a compromised result carries the signals and where they came from',
        () async {
      final client = FakeGuardClient(signals: const <IntegritySignal>[
        IntegritySignal(
            name: 'su-path', source: 'android', detail: '/system/xbin/su'),
        IntegritySignal(
            name: 'magisk-package',
            source: 'android',
            detail: 'com.topjohnwu.magisk'),
      ]);
      final integrity = DeviceIntegrity(
          client: client,
          probe: const DartIntegrityProbe(pathExists: _neverExists));
      final result = await integrity.isCompromised();
      expect(result.compromised, isTrue);
      expect(result.signals, hasLength(2));
      expect(result.signals.first.name, 'su-path');
      expect(result.sources, contains('native'));
      expect(result.summary, contains('su-path'));
      expect(result.toJson()['compromised'], isTrue);
    });

    test('a clean device says clean, and says the native side answered',
        () async {
      final client = FakeGuardClient();
      final integrity = DeviceIntegrity(
          client: client,
          probe: const DartIntegrityProbe(pathExists: _neverExists));
      final result = await integrity.isCompromised();
      expect(result.compromised, isFalse);
      expect(result.signals, isEmpty);
      expect(result.sources, contains('native'));
      expect(result.unavailable, isEmpty);
      expect(result.summary, contains('the device looks clean'));
      expect(result.summary, contains('answered: dart, native'));
    });

    test('a missing plugin is reported as unavailable, not as a clean device',
        () async {
      final client = FakeGuardClient(isAvailable: false);
      final integrity = DeviceIntegrity(
          client: client,
          probe: const DartIntegrityProbe(pathExists: _neverExists));
      final result = await integrity.isCompromised();
      expect(result.compromised, isFalse);
      expect(result.unavailable, isNotEmpty);
      expect(result.summary, contains('not fully checked'));
      expect(result.summary, isNot(contains('looks clean')));
    });

    test('a throwing client is caught and reported', () async {
      final client = FakeGuardClient(throwUnavailable: true);
      final integrity = DeviceIntegrity(
          client: client,
          probe: const DartIntegrityProbe(pathExists: _neverExists));
      final result = await integrity.isCompromised();
      expect(result.unavailable.join(' '), contains('not registered'));
    });

    test('isRooted only counts android signals', () async {
      final client = FakeGuardClient(signals: const <IntegritySignal>[
        IntegritySignal(
            name: 'jailbreak-path',
            source: 'ios',
            detail: '/Applications/Cydia.app'),
      ]);
      final integrity = DeviceIntegrity(
          client: client,
          probe: const DartIntegrityProbe(pathExists: _neverExists));
      final result = await integrity.isRooted();
      expect(result.compromised, isFalse);
    });

    test('isJailbroken only counts ios signals', () async {
      final client = FakeGuardClient(signals: const <IntegritySignal>[
        IntegritySignal(
            name: 'jailbreak-path',
            source: 'ios',
            detail: '/Applications/Cydia.app'),
      ]);
      final integrity = DeviceIntegrity(
          client: client,
          probe: const DartIntegrityProbe(pathExists: _neverExists));
      final result = await integrity.isJailbroken();
      expect(result.compromised, isTrue);
      expect(result.signals.single.source, 'ios');
    });

    test('the dart probe contributes its own signals', () async {
      final integrity = DeviceIntegrity(
        client: FakeGuardClient(),
        probe: const DartIntegrityProbe(
            pathExists: _alwaysExists, operatingSystem: 'android'),
      );
      final result = await integrity.isCompromised();
      expect(result.sources, contains('dart'));
      expect(result.signals.any((signal) => signal.source == 'dart'), isTrue);
    });

    test('no client means the dart probe alone, and says so', () async {
      final integrity = DeviceIntegrity(
          probe: const DartIntegrityProbe(pathExists: _neverExists));
      final result = await integrity.isCompromised();
      expect(result.unavailable.join(' '), contains('no client'));
    });
  });

  group('ScreenGuard', () {
    test('enable and disable are idempotent', () async {
      final client = FakeGuardClient();
      final guard = ScreenGuard(client: client);
      await guard.enable();
      await guard.enable();
      expect(client.secureScreenCalls, <bool>[true]);
      expect(guard.isEnabled, isTrue);
      expect(guard.platformCalls, 1);

      await guard.disable();
      await guard.disable();
      expect(client.secureScreenCalls, <bool>[true, false]);
      expect(guard.isEnabled, isFalse);
      expect(guard.platformCalls, 2);
    });

    test('screenshot events arrive on the stream', () async {
      final client = FakeGuardClient();
      final guard = ScreenGuard(client: client);
      final events = <ScreenshotEvent>[];
      final subscription = guard.onScreenshot.listen(events.add);
      client.controller.add(const ScreenshotEvent(type: 'screenshot'));
      await Future<void>.delayed(Duration.zero);
      expect(events.single.type, 'screenshot');
      await subscription.cancel();
    });

    test('screen capture is null when the platform cannot say', () async {
      final guard = ScreenGuard(client: FakeGuardClient());
      expect(await guard.isScreenCaptured(), isNull);
    });

    test('screen capture is true when the platform says so', () async {
      final guard = ScreenGuard(client: FakeGuardClient(captured: true));
      expect(await guard.isScreenCaptured(), isTrue);
    });
  });
}

bool _neverExists(String path) => false;
bool _alwaysExists(String path) => true;

bool _never(String path) => false;
