import 'dart:async';

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app/guard.dart';
import 'package:secure_app_demo/main.dart';

/// Answers like the plugin does, without a platform channel: the demo takes a
/// [GuardClient] for exactly this.
class FakeGuardClient implements GuardClient {
  FakeGuardClient({this.signals = const <IntegritySignal>[], this.isAvailable = true});

  final List<IntegritySignal> signals;
  final bool isAvailable;
  final StreamController<ScreenshotEvent> controller = StreamController<ScreenshotEvent>.broadcast();
  final List<bool> secureScreenCalls = <bool>[];

  @override
  Future<bool> get available => Future<bool>.value(isAvailable);

  @override
  Future<bool?> nativeVpnActive() async => null;

  @override
  Future<List<IntegritySignal>> nativeIntegritySignals() async => signals;

  @override
  Future<void> setSecureScreen(bool enabled) async => secureScreenCalls.add(enabled);

  @override
  Future<bool?> isScreenCaptured() async => null;

  @override
  Stream<ScreenshotEvent> get screenshots => controller.stream;
}

void main() {
  /// A tall surface, so every section is laid out and tappable.
  Future<void> pumpDemo(WidgetTester tester, {GuardClient? client}) async {
    tester.view.physicalSize = const Size(1200, 4000);
    tester.view.devicePixelRatio = 1.0;
    addTearDown(tester.view.reset);
    await tester.pumpWidget(DemoApp(guardClient: client));
    await tester.pump(const Duration(milliseconds: 50));
  }

  testWidgets('the logger panel shows redacted output', (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    await tester.tap(find.text('Log the call'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('********'), findsWidgets);
    expect(find.textContaining('4111111111111111'), findsNothing);
    expect(find.textContaining('eyJhbGciOiJIUzI1NiJ9'), findsNothing);
    expect(find.textContaining('+201029124239'), findsNothing);
    expect(find.textContaining('ORD-9931'), findsWidgets);
  });

  testWidgets('the integrity panel lists every signal with its source', (WidgetTester tester) async {
    final client = FakeGuardClient(signals: const <IntegritySignal>[
      IntegritySignal(name: 'su-path', source: 'android', detail: '/system/xbin/su'),
      IntegritySignal(name: 'test-keys', source: 'android', detail: 'test-keys'),
    ]);
    await pumpDemo(tester, client: client);
    await tester.tap(find.text('Check this device'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('COMPROMISED'), findsOneWidget);
    expect(find.textContaining('su-path [android] /system/xbin/su'), findsOneWidget);
    expect(find.textContaining('test-keys [android]'), findsOneWidget);
  });

  testWidgets('the screen guard toggles and counts screenshots', (WidgetTester tester) async {
    final client = FakeGuardClient();
    await pumpDemo(tester, client: client);
    expect(find.textContaining('Screen protection: off'), findsOneWidget);

    await tester.tap(find.text('Enable screen protection'));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.textContaining('Screen protection: ACTIVE'), findsOneWidget);
    expect(client.secureScreenCalls, <bool>[true]);

    await tester.tap(find.text('Disable screen protection'));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.textContaining('Screen protection: off'), findsOneWidget);
    expect(client.secureScreenCalls, <bool>[true, false]);

    client.controller.add(const ScreenshotEvent(type: 'screenshot'));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.textContaining('Screenshots detected: 1'), findsOneWidget);
  });

  testWidgets('a clean device says it looks clean, not that the check failed', (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    await tester.tap(find.text('Check this device'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('No signals. The device looks clean.'), findsOneWidget);
    expect(find.textContaining('sources that answered: dart, native'), findsOneWidget);
    expect(find.textContaining('NOT FULLY CHECKED'), findsNothing);
    expect(find.textContaining('COMPROMISED'), findsNothing);
  });

  testWidgets('an unavailable plugin says so instead of showing a green tick', (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient(isAvailable: false));
    await tester.tap(find.text('Check this device'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('NOT FULLY CHECKED'), findsOneWidget);
    expect(find.textContaining('not checked:'), findsOneWidget);
    expect(find.textContaining('looks clean'), findsNothing);
  });

  testWidgets('the scan commands are on screen', (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    expect(find.textContaining('dart run secure_app scan .'), findsOneWidget);
    expect(find.textContaining('dart run secure_app fix --dry-run'), findsOneWidget);
    expect(find.textContaining('dart run secure_app runtime . --check'), findsOneWidget);
  });

  testWidgets('every section is present', (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    expect(find.textContaining('1. Redacting logger'), findsOneWidget);
    expect(find.textContaining('2. dio interceptor'), findsOneWidget);
    expect(find.textContaining('3. Device integrity'), findsOneWidget);
    expect(find.textContaining('4. Screen guard'), findsOneWidget);
    expect(find.textContaining('5. Guard file and its dio interceptor'), findsOneWidget);
    expect(find.textContaining('6. How to scan this app'), findsOneWidget);
  });
}
