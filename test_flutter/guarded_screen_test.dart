// The gate renders widgets, so it runs under `flutter test`.

import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app/guard.dart';

/// Answers every screen call and counts them.
class FakeClient implements GuardClient {
  final List<bool> screenCalls = <bool>[];

  @override
  Future<void> setSecureScreen(bool enabled) async => screenCalls.add(enabled);

  @override
  Future<bool?> isScreenCaptured() async => null;

  @override
  Future<bool> get available async => true;

  @override
  Future<List<IntegritySignal>> nativeIntegritySignals() async =>
      const <IntegritySignal>[];

  @override
  Future<bool?> nativeVpnActive() async => null;

  @override
  Stream<ScreenshotEvent> get screenshots =>
      const Stream<ScreenshotEvent>.empty();
}

/// A client that also reports overlays, the way the Android one does.
class ObscuredFakeClient extends FakeClient implements ObscuredAware {
  final StreamController<bool> controller = StreamController<bool>.broadcast();

  @override
  Stream<bool> get obscured => controller.stream;
}

class Counter extends StatefulWidget {
  const Counter({super.key});

  @override
  State<Counter> createState() => CounterState();
}

class CounterState extends State<Counter> {
  int taps = 0;

  @override
  Widget build(BuildContext context) => GestureDetector(
        onTap: () => setState(() => taps++),
        child: Text('taps $taps', textDirection: TextDirection.ltr),
      );
}

void main() {
  final cover = find.byKey(GuardedScreen.defaultCoverKey);

  /// Delivers one overlay event and lets the frame that follows it build.
  Future<void> overlay(
      WidgetTester tester, StreamController<bool> events, bool value) async {
    events.add(value);
    await tester.pump();
    await tester.pump();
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

  testWidgets('the cover is up while locked and gone when unlocked',
      (tester) async {
    final controller = GuardedScreenController(locked: true);
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        child: const Text('account balance'),
      ),
    ));

    expect(cover, findsOneWidget);

    controller.unlock();
    await tester.pump();
    expect(cover, findsNothing);

    controller.lock();
    await tester.pump();
    expect(cover, findsOneWidget);
  });

  testWidgets('the child keeps its state across a lock', (tester) async {
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(controller: controller, child: const Counter()),
    ));

    await tester.tap(find.byType(Counter));
    await tester.pump();
    expect(find.text('taps 1'), findsOneWidget);

    controller.lock();
    await tester.pump();
    expect(cover, findsOneWidget);

    controller.unlock();
    await tester.pump();
    expect(find.text('taps 1'), findsOneWidget,
        reason: 'the screen must not be rebuilt from scratch by the lock');
  });

  testWidgets('the child cannot be tapped through the cover', (tester) async {
    final controller = GuardedScreenController(locked: true);
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(controller: controller, child: const Counter()),
    ));

    await tester.tap(find.byType(Counter), warnIfMissed: false);
    await tester.pump();
    expect(find.text('taps 0'), findsOneWidget);
  });

  testWidgets('going to the background locks the screen', (tester) async {
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(controller: controller, child: const Text('card')),
    ));
    expect(cover, findsNothing);

    await background(tester);
    expect(controller.isLocked, isTrue);
    expect(cover, findsOneWidget);
  });

  testWidgets('coming back asks the app to unlock, and a yes unlocks',
      (tester) async {
    var asked = 0;
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        onUnlockRequested: () async {
          asked++;
          return true;
        },
        child: const Text('card'),
      ),
    ));

    await background(tester);
    await foreground(tester);
    await tester.pumpAndSettle();

    expect(asked, 1);
    expect(controller.isLocked, isFalse);
  });

  testWidgets('a refused unlock leaves the cover up', (tester) async {
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        onUnlockRequested: () async => false,
        child: const Text('card'),
      ),
    ));

    await background(tester);
    await foreground(tester);
    await tester.pumpAndSettle();

    expect(controller.isLocked, isTrue);
    expect(cover, findsOneWidget);
  });

  testWidgets('a failing unlock is reported and keeps the cover up',
      (tester) async {
    Object? reported;
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        onUnlockRequested: () async => throw StateError('no biometrics'),
        onError: (error) => reported = error,
        child: const Text('card'),
      ),
    ));

    await background(tester);
    await foreground(tester);
    await tester.pumpAndSettle();

    expect(reported, isA<StateError>());
    expect(controller.isLocked, isTrue);
  });

  testWidgets('unlockOnResume unlocks without asking', (tester) async {
    var asked = 0;
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        unlockOnResume: true,
        onUnlockRequested: () async {
          asked++;
          return false;
        },
        child: const Text('card'),
      ),
    ));

    await background(tester);
    await foreground(tester);
    await tester.pumpAndSettle();

    expect(asked, 0);
    expect(controller.isLocked, isFalse);
  });

  testWidgets('a custom cover replaces the default one', (tester) async {
    final controller = GuardedScreenController(locked: true);
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        cover: const Text('locked'),
        child: const Text('card'),
      ),
    ));

    expect(cover, findsNothing);
    expect(find.text('locked'), findsOneWidget);
  });

  testWidgets('the platform flag follows the widget in and out of the tree',
      (tester) async {
    final client = FakeClient();
    final protection = ScreenProtection(guard: ScreenGuard(client: client));
    final controller = GuardedScreenController();

    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        protection: protection,
        name: 'cardDetails',
        child: const Text('card'),
      ),
    ));
    await tester.pumpAndSettle();
    expect(client.screenCalls, <bool>[true]);
    expect(protection.screens, contains('cardDetails'));

    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    expect(client.screenCalls, <bool>[true, false]);
    expect(protection.screens, isEmpty);
  });

  testWidgets(
      'an overlay covers the screen, refuses input, and uncovers '
      'itself when the overlay goes', (tester) async {
    final overlays = StreamController<bool>.broadcast();
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        obscured: overlays.stream,
        child: const Counter(),
      ),
    ));
    expect(cover, findsNothing);

    await overlay(tester, overlays, true);
    expect(controller.isObscured, isTrue);
    expect(controller.isCovered, isTrue);
    expect(cover, findsOneWidget);

    await tester.tap(find.byType(Counter), warnIfMissed: false);
    await tester.pump();
    expect(find.text('taps 0'), findsOneWidget,
        reason: 'a tap under an overlay must not reach the app');

    await overlay(tester, overlays, false);
    expect(controller.isObscured, isFalse);
    expect(cover, findsNothing);
    expect(controller.isLocked, isFalse,
        reason: 'an overlay covers, it does not lock');

    await overlays.close();
  });

  testWidgets('a custom obscured cover replaces the default one',
      (tester) async {
    final overlays = StreamController<bool>.broadcast();
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        obscured: overlays.stream,
        obscuredCover: const Text('another app is over this screen'),
        child: const Text('card'),
      ),
    ));

    await overlay(tester, overlays, true);
    expect(cover, findsNothing);
    expect(find.text('another app is over this screen'), findsOneWidget);

    await overlays.close();
  });

  testWidgets('unlocking does not uncover a screen that is still obscured',
      (tester) async {
    final overlays = StreamController<bool>.broadcast();
    final controller = GuardedScreenController(locked: true);
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        obscured: overlays.stream,
        child: const Text('card'),
      ),
    ));

    await overlay(tester, overlays, true);
    controller.unlock();
    await tester.pump();
    expect(controller.isLocked, isFalse);
    expect(cover, findsOneWidget,
        reason: 'the overlay is still there, so the screen stays covered');

    await overlay(tester, overlays, false);
    expect(cover, findsNothing);

    await overlays.close();
  });

  testWidgets(
      'the obscured signal comes from the protection when the widget '
      'is not given one', (tester) async {
    final client = ObscuredFakeClient();
    final protection = ScreenProtection(guard: ScreenGuard(client: client));
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        protection: protection,
        name: 'cardDetails',
        child: const Text('card'),
      ),
    ));
    await tester.pumpAndSettle();
    expect(cover, findsNothing);

    await overlay(tester, client.controller, true);
    expect(controller.isObscured, isTrue);
    expect(cover, findsOneWidget);

    await overlay(tester, client.controller, false);
    expect(cover, findsNothing);

    await client.controller.close();
  });

  testWidgets('leaving the tree clears the obscured state', (tester) async {
    final overlays = StreamController<bool>.broadcast();
    final controller = GuardedScreenController();
    await tester.pumpWidget(Directionality(
      textDirection: TextDirection.ltr,
      child: GuardedScreen(
        controller: controller,
        obscured: overlays.stream,
        child: const Text('card'),
      ),
    ));
    await overlay(tester, overlays, true);
    expect(controller.isObscured, isTrue);

    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump();
    expect(controller.isObscured, isFalse,
        reason: 'a stale overlay flag must not outlive the screen');

    await overlays.close();
  });
}
