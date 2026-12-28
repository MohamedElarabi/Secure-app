import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app/guard.dart';

/// The channel tests: a mocked platform, the real [FlutterGuardClient].
void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  const methodChannel = MethodChannel('secure_app/guard');
  const eventChannel = EventChannel('secure_app/guard/screenshots');
  const obscuredChannel = EventChannel('secure_app/guard/obscured');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  void mockMethods(Future<Object?> Function(MethodCall call) handler) {
    messenger.setMockMethodCallHandler(methodChannel, handler);
  }

  tearDown(() {
    messenger.setMockMethodCallHandler(methodChannel, null);
    messenger.setMockStreamHandler(eventChannel, null);
    messenger.setMockStreamHandler(obscuredChannel, null);
  });

  test('integrity signals are parsed into result objects', () async {
    mockMethods((call) async {
      if (call.method == 'isAvailable') return true;
      if (call.method == 'integritySignals') {
        return <Map<String, String>>[
          <String, String>{
            'name': 'su-path',
            'source': 'android',
            'detail': '/system/xbin/su'
          },
          <String, String>{
            'name': 'test-keys',
            'source': 'android',
            'detail': 'test-keys'
          },
        ];
      }
      return null;
    });

    final integrity = DeviceIntegrity(
        client: FlutterGuardClient(),
        probe: const DartIntegrityProbe(pathExists: _never));
    final result = await integrity.isCompromised();
    expect(result.compromised, isTrue);
    expect(result.signals.map((signal) => signal.name),
        <String>['su-path', 'test-keys']);
    expect(result.signals.first.source, 'android');
    expect(result.unavailable, isEmpty);
  });

  test('a malformed entry is skipped instead of throwing', () async {
    mockMethods((call) async {
      if (call.method == 'isAvailable') return true;
      if (call.method == 'integritySignals') {
        return <Object?>[
          <String, Object?>{'source': 'android'}, // no name
          <String, Object?>{'name': 'su-path', 'source': 'android'},
          'not a map',
        ];
      }
      return null;
    });
    final signals = await FlutterGuardClient().nativeIntegritySignals();
    expect(signals, hasLength(1));
    expect(signals.single.name, 'su-path');
  });

  test('setSecureScreen sends the flag and is idempotent through ScreenGuard',
      () async {
    final calls = <Object?>[];
    mockMethods((call) async {
      if (call.method == 'setSecureScreen') calls.add(call.arguments);
      return null;
    });
    final guard = ScreenGuard(client: FlutterGuardClient());
    await guard.enable();
    await guard.enable();
    await guard.disable();
    expect(calls, <Object?>[
      <String, Object?>{'enabled': true},
      <String, Object?>{'enabled': false},
    ]);
  });

  test('an unregistered plugin is unavailable, not an exception', () async {
    // No mock handler: the messenger answers MissingPluginException.
    final client = FlutterGuardClient();
    expect(await client.available, isFalse);
    final result = await DeviceIntegrity(
            client: client, probe: const DartIntegrityProbe(pathExists: _never))
        .isCompromised();
    expect(result.compromised, isFalse);
    expect(result.unavailable, isNotEmpty);
  });

  test('screenshot events are delivered on the stream', () async {
    messenger.setMockStreamHandler(
      eventChannel,
      MockStreamHandler.inline(
        onListen: (arguments, events) => events.success(<String, Object?>{
          'type': 'screenshot',
          'detail': 'content://media/1'
        }),
      ),
    );
    final event = await FlutterGuardClient()
        .screenshots
        .first
        .timeout(const Duration(seconds: 5));
    expect(event.type, 'screenshot');
    expect(event.detail, 'content://media/1');
  });

  test('isScreenCaptured passes null through when Android cannot answer',
      () async {
    mockMethods((call) async => null);
    expect(await FlutterGuardClient().isScreenCaptured(), isNull);
  });

  test('isScreenCaptured passes true through when iOS answers', () async {
    mockMethods((call) async => true);
    expect(await FlutterGuardClient().isScreenCaptured(), isTrue);
  });

  test(
      'developer options and USB debugging arrive as signals, not a '
      'compromise', () async {
    mockMethods((call) async {
      if (call.method == 'isAvailable') return true;
      if (call.method == 'integritySignals') {
        return <Map<String, String>>[
          <String, String>{
            'name': 'usb-debugging',
            'source': 'android',
            'detail': 'Settings.Global.ADB_ENABLED is 1: USB debugging is on'
          },
          <String, String>{
            'name': 'developer-options',
            'source': 'android',
            'detail': 'Settings.Global.DEVELOPMENT_SETTINGS_ENABLED is 1'
          },
        ];
      }
      return null;
    });

    final result = await DeviceIntegrity(
      client: FlutterGuardClient(),
      probe: const DartIntegrityProbe(pathExists: _never),
    ).isCompromised();

    expect(result.signals.map((signal) => signal.name),
        <String>['usb-debugging', 'developer-options']);
    expect(result.usbDebugging, isTrue);
    expect(result.developerOptions, isTrue);
    expect(result.compromised, isFalse);
  });

  test('the policy sees the developer signal without any new wiring', () async {
    mockMethods((call) async {
      if (call.method == 'isAvailable') return true;
      if (call.method == 'integritySignals') {
        return <Map<String, String>>[
          <String, String>{
            'name': 'usb-debugging',
            'source': 'android',
            'detail': 'Settings.Global.ADB_ENABLED is 1'
          },
        ];
      }
      return null;
    });

    final decision = await ThreatGuard(
      policy: ThreatPolicy.production(),
      client: FlutterGuardClient(),
    ).evaluate();

    expect(decision.verdictFor(Threat.developer).detected, isTrue);
    expect(decision.blocked, isFalse);
  });

  test('overlay events come through the obscured channel', () async {
    final events = StreamController<Object?>();
    addTearDown(events.close);
    messenger.setMockStreamHandler(
      obscuredChannel,
      MockStreamHandler.inline(
        onListen: (arguments, sink) {
          events.stream.listen(
            (event) => sink.success(event),
            onError: (Object error) =>
                sink.error(code: 'error', message: error.toString()),
          );
        },
      ),
    );

    final seen = <bool>[];
    final subscription = FlutterGuardClient().obscured.listen(seen.add);
    addTearDown(subscription.cancel);

    events.add(true);
    await Future<void>.delayed(Duration.zero);
    events.add(false);
    await Future<void>.delayed(Duration.zero);

    expect(seen, <bool>[true, false]);
  });

  test('a non-bool overlay event is read as not obscured', () async {
    messenger.setMockStreamHandler(
      obscuredChannel,
      MockStreamHandler.inline(
          onListen: (arguments, sink) => sink.success('?')),
    );
    expect(
      await FlutterGuardClient()
          .obscured
          .first
          .timeout(const Duration(seconds: 5)),
      isFalse,
    );
  });

  test('an overlay channel error reads as not obscured', () async {
    messenger.setMockStreamHandler(
      obscuredChannel,
      MockStreamHandler.inline(
        onListen: (arguments, sink) =>
            sink.error(code: 'unavailable', message: 'no view'),
      ),
    );
    expect(
      await FlutterGuardClient()
          .obscured
          .first
          .timeout(const Duration(seconds: 5)),
      isFalse,
    );
  });
}

bool _never(String path) => false;
