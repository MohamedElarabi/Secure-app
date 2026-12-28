import 'dart:async';

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app/guard.dart';
import 'package:secure_app_demo/main.dart';

/// Answers like the plugin does, without a platform channel: the demo takes a
/// [GuardClient] for exactly this.
class FakeGuardClient implements GuardClient {
  FakeGuardClient(
      {this.signals = const <IntegritySignal>[], this.isAvailable = true});

  final List<IntegritySignal> signals;
  final bool isAvailable;
  final StreamController<ScreenshotEvent> controller =
      StreamController<ScreenshotEvent>.broadcast();
  final List<bool> secureScreenCalls = <bool>[];

  @override
  Future<bool> get available => Future<bool>.value(isAvailable);

  @override
  Future<bool?> nativeVpnActive() async => null;

  @override
  Future<List<IntegritySignal>> nativeIntegritySignals() async => signals;

  @override
  Future<void> setSecureScreen(bool enabled) async =>
      secureScreenCalls.add(enabled);

  @override
  Future<bool?> isScreenCaptured() async => null;

  @override
  Stream<ScreenshotEvent> get screenshots => controller.stream;
}

/// The same fake, plus the overlay signal the Android plugin sends.
class ObscuredGuardClient extends FakeGuardClient implements ObscuredAware {
  final StreamController<bool> overlays = StreamController<bool>.broadcast();

  @override
  Stream<bool> get obscured => overlays.stream;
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

  Future<void> background(WidgetTester tester) async {
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump();
  }

  Future<void> foreground(WidgetTester tester) async {
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
  }

  testWidgets('the logger panel shows redacted output',
      (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    await tester.tap(find.text('Log the call'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('********'), findsWidgets);
    expect(find.textContaining('4111111111111111'), findsNothing);
    expect(find.textContaining('eyJhbGciOiJIUzI1NiJ9'), findsNothing);
    expect(find.textContaining('+201029124239'), findsNothing);
    expect(find.textContaining('ORD-9931'), findsWidgets);
  });

  testWidgets('the integrity panel lists every signal with its source',
      (WidgetTester tester) async {
    final client = FakeGuardClient(signals: const <IntegritySignal>[
      IntegritySignal(
          name: 'su-path', source: 'android', detail: '/system/xbin/su'),
      IntegritySignal(
          name: 'test-keys', source: 'android', detail: 'test-keys'),
    ]);
    await pumpDemo(tester, client: client);
    await tester.tap(find.text('Check this device'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('COMPROMISED'), findsOneWidget);
    expect(find.textContaining('su-path [android] /system/xbin/su'),
        findsOneWidget);
    expect(find.textContaining('test-keys [android]'), findsOneWidget);
  });

  testWidgets('the screen guard toggles and counts screenshots',
      (WidgetTester tester) async {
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

  testWidgets('a clean device says it looks clean, not that the check failed',
      (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    await tester.tap(find.text('Check this device'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('No signals. The device looks clean.'),
        findsOneWidget);
    expect(find.textContaining('sources that answered: dart, native'),
        findsOneWidget);
    expect(find.textContaining('NOT FULLY CHECKED'), findsNothing);
    expect(find.textContaining('COMPROMISED'), findsNothing);
  });

  testWidgets('an unavailable plugin says so instead of showing a green tick',
      (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient(isAvailable: false));
    await tester.tap(find.text('Check this device'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('NOT FULLY CHECKED'), findsOneWidget);
    expect(find.textContaining('not checked:'), findsOneWidget);
    expect(find.textContaining('looks clean'), findsNothing);
  });

  testWidgets('the protected screen turns the flag on and off',
      (WidgetTester tester) async {
    final client = FakeGuardClient();
    await pumpDemo(tester, client: client);

    final button = find.text('Open the card screen');
    await tester.ensureVisible(button);
    await tester.pump();
    await tester.tap(button);
    await tester.pumpAndSettle();

    expect(find.text('Card details'), findsOneWidget);
    expect(client.secureScreenCalls, <bool>[true]);

    await tester.pageBack();
    await tester.pumpAndSettle();

    expect(client.secureScreenCalls, <bool>[true, false]);
    await tester.ensureVisible(find.text('8. Per-screen protection'));
    await tester.pump();
    expect(find.textContaining('screens: (none)'), findsOneWidget);
  });

  testWidgets('a simulated screenshot produces a new decision through watch()',
      (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());

    final button = find.text('Simulate a screenshot');
    await tester.ensureVisible(button);
    await tester.pump();
    // The decision re-runs the device checks, which touch real interfaces.
    await tester.runAsync(() async {
      await tester.tap(button);
      await Future<void>.delayed(const Duration(milliseconds: 400));
    });
    await tester.pump();

    expect(find.textContaining('WATCH()'), findsOneWidget);
    expect(find.textContaining('screenshot restrict'), findsOneWidget);
    expect(find.textContaining('offline: cardDetails'), findsWidgets);
  });

  testWidgets('the scan commands are on screen', (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    expect(find.textContaining('dart run secure_app scan .'), findsOneWidget);
    expect(find.textContaining('dart run secure_app fix --dry-run'),
        findsOneWidget);
    expect(find.textContaining('dart run secure_app runtime . --check'),
        findsOneWidget);
  });

  testWidgets('every section is present', (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    expect(find.textContaining('1. Redacting logger'), findsOneWidget);
    expect(find.textContaining('2. dio interceptor'), findsOneWidget);
    expect(find.textContaining('3. Device integrity'), findsOneWidget);
    expect(find.textContaining('4. Screen guard'), findsOneWidget);
    expect(find.textContaining('5. Guard file and its dio interceptor'),
        findsOneWidget);
    expect(find.textContaining('6. How to scan this app'), findsOneWidget);
    expect(find.textContaining('7. Threat response policy'), findsOneWidget);
    expect(find.textContaining('8. Per-screen protection'), findsOneWidget);
  });

  testWidgets('the policy panel shows all five decisions on the same device',
      (WidgetTester tester) async {
    await pumpDemo(
      tester,
      client: FakeGuardClient(
        signals: const <IntegritySignal>[
          IntegritySignal(
              name: 'su-path', source: 'android', detail: '/system/bin/su')
        ],
      ),
    );
    await tester.ensureVisible(find.text('Apply all five policies'));
    await tester.pump();
    // The VPN probe lists real network interfaces, so the decision needs a real
    // event loop; runAsync gives it one instead of the test's fake clock.
    await tester.runAsync(() async {
      await tester.tap(find.text('Apply all five policies'));
      await Future<void>.delayed(const Duration(milliseconds: 300));
    });
    await tester.pump();

    expect(find.textContaining('PRODUCTION'), findsOneWidget);
    expect(find.textContaining('STAGING'), findsWidgets);
    expect(find.textContaining('TEST'), findsOneWidget);
    expect(find.textContaining('STAGING-EU'), findsOneWidget);
    expect(find.textContaining('DEVELOPMENT'), findsOneWidget);
    // The threat the app declared, decided by the policy it built itself.
    expect(find.textContaining('card-skimmer'), findsWidgets);
    expect(find.textContaining('OFFLINE'), findsWidgets);
  });

  testWidgets(
      'an overlay puts a plain notice on screen and takes it away again',
      (WidgetTester tester) async {
    final client = ObscuredGuardClient();
    addTearDown(client.overlays.close);
    await pumpDemo(tester, client: client);
    // The gate covers the home only in whole-app mode.
    await tester.tap(find.text('Whole app'));
    await tester.pump();

    expect(find.text('secure_app demo'), findsOneWidget);
    expect(find.text('Another app is drawn over this screen'), findsNothing);

    client.overlays.add(true);
    await tester.pump();
    await tester.pump();

    expect(find.text('Another app is drawn over this screen'), findsOneWidget);
    expect(find.text('Input is blocked until it goes away.'), findsOneWidget);

    // The screen underneath is still mounted, so its text is still in the tree;
    // what matters is that a tap on it does nothing while the cover is up.
    await tester.tap(find.text('Log the call'), warnIfMissed: false);
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('No lines logged yet.'), findsOneWidget,
        reason: 'a tap under an overlay must not reach the app');

    client.overlays.add(false);
    await tester.pump();
    await tester.pump();

    expect(find.text('Another app is drawn over this screen'), findsNothing);
    expect(find.text('Log the call'), findsOneWidget);

    await tester.tap(find.text('Log the call'));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('No lines logged yet.'), findsNothing,
        reason: 'the screen works again once the overlay is gone');
  });

  testWidgets(
      'developer options show as a finding, not as a compromised device',
      (WidgetTester tester) async {
    final client = FakeGuardClient(signals: const <IntegritySignal>[
      IntegritySignal(
          name: 'usb-debugging',
          source: 'android',
          detail: 'Settings.Global.ADB_ENABLED is 1: USB debugging is on'),
      IntegritySignal(
          name: 'developer-options',
          source: 'android',
          detail: 'Settings.Global.DEVELOPMENT_SETTINGS_ENABLED is 1'),
    ]);
    await pumpDemo(tester, client: client);
    await tester.tap(find.text('Check this device'));
    await tester.pump(const Duration(milliseconds: 100));

    expect(find.textContaining('COMPROMISED'), findsNothing);
    expect(find.textContaining('No compromise signals'), findsOneWidget);
    expect(find.textContaining('usb-debugging'), findsWidgets);
    expect(find.textContaining('developer-options'), findsWidgets);
  });

  testWidgets('the overlay switch turns the cover off and on',
      (WidgetTester tester) async {
    final client = ObscuredGuardClient();
    addTearDown(client.overlays.close);
    await pumpDemo(tester, client: client);
    await tester.tap(find.text('Whole app'));
    await tester.pump();

    client.overlays.add(true);
    await tester.pump();
    await tester.pump();
    expect(find.text('Another app is drawn over this screen'), findsOneWidget);

    // The cover is in the way, as it should be: the overlay has to go before
    // the switch can be reached.
    await tester.tap(find.text('Overlay protection'), warnIfMissed: false);
    await tester.pump();
    expect(find.text('Another app is drawn over this screen'), findsOneWidget,
        reason: 'a tap on a control under the cover must not reach it');

    client.overlays.add(false);
    await tester.pump();
    await tester.pump();
    expect(find.text('Another app is drawn over this screen'), findsNothing);

    // Off: the stream is no longer wired into the gate at all.
    await tester.tap(find.text('Overlay protection'));
    await tester.pump();
    client.overlays.add(true);
    await tester.pump();
    await tester.pump();
    expect(find.text('Another app is drawn over this screen'), findsNothing,
        reason: 'with the switch off, an overlay must not cover anything');

    await tester.tap(find.text('Log the call'));
    await tester.pump(const Duration(milliseconds: 100));
    expect(find.text('No lines logged yet.'), findsNothing,
        reason: 'and taps go through');

    // Back on, and the cover returns with the next event.
    client.overlays.add(false);
    await tester.pump();
    await tester.tap(find.text('Overlay protection'));
    await tester.pump();
    client.overlays.add(true);
    await tester.pump();
    await tester.pump();
    expect(find.text('Another app is drawn over this screen'), findsOneWidget);
  });

  testWidgets('the background lock switch decides whether leaving covers',
      (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    await tester.tap(find.text('Whole app'));
    await tester.pump();
    final cover = find.byKey(GuardedScreen.defaultCoverKey);

    await background(tester);
    expect(cover, findsOneWidget, reason: 'the switch is on by default');

    await foreground(tester);
    await tester.tap(find.text('Unlock'));
    await tester.pumpAndSettle();
    expect(cover, findsNothing);

    await tester.tap(find.text('Lock in the background'));
    await tester.pump();
    await background(tester);
    expect(cover, findsNothing,
        reason: 'with the switch off, leaving the app must not cover it');

    await foreground(tester);
    await tester.pumpAndSettle();
    expect(find.text('Unlock this screen?'), findsNothing);
  });

  testWidgets('the unlock question asks, and a refusal keeps the cover up',
      (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());
    await tester.tap(find.text('Whole app'));
    await tester.pump();
    final cover = find.byKey(GuardedScreen.defaultCoverKey);

    await background(tester);
    await foreground(tester);
    await tester.pumpAndSettle();
    expect(find.text('Unlock this screen?'), findsOneWidget);

    await tester.tap(find.text('Stay covered'));
    await tester.pumpAndSettle();
    expect(cover, findsOneWidget, reason: 'a refusal leaves it covered');

    await background(tester);
    await foreground(tester);
    await tester.pumpAndSettle();
    await tester.tap(find.text('Unlock'));
    await tester.pumpAndSettle();
    expect(cover, findsNothing);

    // With the question off, it comes back on its own.
    await tester.tap(find.text('Ask before unlocking'));
    await tester.pump();
    await background(tester);
    await foreground(tester);
    await tester.pumpAndSettle();
    expect(find.text('Unlock this screen?'), findsNothing);
    expect(cover, findsNothing);
  });

  testWidgets('the scope decides what the gate covers',
      (WidgetTester tester) async {
    final client = ObscuredGuardClient();
    addTearDown(client.overlays.close);
    await pumpDemo(tester, client: client);

    // The protected screen is guarded on its own.
    await tester.tap(find.text('Protected screen'));
    await tester.pumpAndSettle();
    client.overlays.add(true);
    await tester.pump();
    await tester.pump();
    expect(find.text('Another app is drawn over this screen'), findsOneWidget);

    client.overlays.add(false);
    await tester.pump();
    await tester.pump();
    await tester.pageBack();
    await tester.pumpAndSettle();

    // Back on the home, which is not guarded in one-screen mode.
    client.overlays.add(true);
    await tester.pump();
    await tester.pump();
    expect(find.text('Another app is drawn over this screen'), findsNothing,
        reason: 'one-screen mode leaves the rest of the app unguarded');

    // Whole app: now the home is covered too.
    client.overlays.add(false);
    await tester.pump();
    await tester.tap(find.text('Whole app'));
    await tester.pump();
    client.overlays.add(true);
    await tester.pump();
    await tester.pump();
    expect(find.text('Another app is drawn over this screen'), findsOneWidget);
  });

  testWidgets('the language switch changes the words and the direction',
      (WidgetTester tester) async {
    await pumpDemo(tester, client: FakeGuardClient());

    expect(find.text('Screen gate'), findsOneWidget);
    expect(Directionality.of(tester.element(find.text('Screen gate'))),
        TextDirection.ltr);

    await tester.tap(find.text('العربية'));
    await tester.pumpAndSettle();

    expect(find.text('بوابة الشاشة'), findsOneWidget);
    expect(find.text('Screen gate'), findsNothing);
    expect(Directionality.of(tester.element(find.text('بوابة الشاشة'))),
        TextDirection.rtl);
    expect(find.text('الحماية من الطبقة العائمة'), findsOneWidget);
    expect(find.text('١. سجل يحجب الأسرار'), findsOneWidget);

    await tester.tap(find.text('English'));
    await tester.pumpAndSettle();
    expect(find.text('Screen gate'), findsOneWidget);
    expect(Directionality.of(tester.element(find.text('Screen gate'))),
        TextDirection.ltr);
  });
}
