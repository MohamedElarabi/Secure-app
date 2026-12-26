import 'dart:async';

import 'package:secure_app/src/guard/guard_client.dart';
import 'package:secure_app/src/guard/screen_guard.dart';
import 'package:secure_app/src/guard/screen_protection.dart';
import 'package:test/test.dart';

/// Records the platform calls, and can fail one to see what the screen list
/// does afterwards.
class FakeGuardClient implements GuardClient {
  FakeGuardClient({this.failNext = false});

  bool failNext;
  final List<bool> secureScreenCalls = <bool>[];
  final StreamController<ScreenshotEvent> controller =
      StreamController<ScreenshotEvent>.broadcast();

  @override
  Future<bool> get available async => true;

  @override
  Future<List<IntegritySignal>> nativeIntegritySignals() async =>
      const <IntegritySignal>[];

  @override
  Future<bool?> nativeVpnActive() async => null;

  @override
  Future<void> setSecureScreen(bool enabled) async {
    if (failNext) {
      failNext = false;
      throw StateError('the platform refused');
    }
    secureScreenCalls.add(enabled);
  }

  @override
  Future<bool?> isScreenCaptured() async => null;

  @override
  Stream<ScreenshotEvent> get screenshots => controller.stream;
}

void main() {
  group('ScreenProtection', () {
    late FakeGuardClient client;
    late ScreenProtection protection;

    setUp(() {
      client = FakeGuardClient();
      protection = ScreenProtection(guard: ScreenGuard(client: client));
    });

    test('one screen turns the flag on and off', () async {
      expect(protection.isProtecting, isFalse);

      await protection.enter('cardDetails');
      expect(protection.isProtecting, isTrue);
      expect(protection.protects('cardDetails'), isTrue);
      expect(protection.screens, <String>{'cardDetails'});
      expect(protection.isEnabled, isTrue);
      expect(client.secureScreenCalls, <bool>[true]);

      await protection.leave('cardDetails');
      expect(protection.isProtecting, isFalse);
      expect(protection.screens, isEmpty);
      expect(protection.isEnabled, isFalse);
      expect(client.secureScreenCalls, <bool>[true, false]);
    });

    test(
        'two screens: leaving one keeps the flag on, leaving both turns it off',
        () async {
      await protection.enter('cardDetails');
      await protection.enter('transfer');
      expect(client.secureScreenCalls, <bool>[true]);

      await protection.leave('cardDetails');
      expect(protection.isProtecting, isTrue);
      expect(protection.isEnabled, isTrue);
      expect(client.secureScreenCalls, <bool>[true]);

      await protection.leave('transfer');
      expect(protection.isEnabled, isFalse);
      expect(client.secureScreenCalls, <bool>[true, false]);
    });

    test('entering the same screen twice is one protection', () async {
      await protection.enter('cardDetails');
      await protection.enter('cardDetails');
      expect(protection.screens, <String>{'cardDetails'});
      expect(client.secureScreenCalls, <bool>[true]);

      await protection.leave('cardDetails');
      expect(protection.isEnabled, isFalse);
    });

    test('leaving a screen that was never entered does nothing', () async {
      await protection.leave('nowhere');
      expect(client.secureScreenCalls, isEmpty);
      expect(protection.isProtecting, isFalse);
    });

    test('releaseAll clears every screen and turns the flag off', () async {
      await protection.enter('cardDetails');
      await protection.enter('transfer');
      await protection.releaseAll();
      expect(protection.screens, isEmpty);
      expect(protection.isEnabled, isFalse);
      expect(client.secureScreenCalls, <bool>[true, false]);
    });

    test('changes says when protection starts and stops', () async {
      final seen = <bool>[];
      final subscription = protection.changes.listen(seen.add);

      await protection.enter('cardDetails');
      await protection.enter('transfer');
      await protection.leave('cardDetails');
      await protection.leave('transfer');
      await Future<void>.delayed(Duration.zero);

      await subscription.cancel();
      await protection.dispose();

      expect(seen, <bool>[true, true, true, false]);
    });

    test('a screen with no name is refused', () async {
      expect(() => protection.enter('  '), throwsArgumentError);
      expect(client.secureScreenCalls, isEmpty);
    });

    test(
        'a platform failure leaves the list honest and the next screen still works',
        () async {
      client.failNext = true;
      await expectLater(protection.enter('cardDetails'), throwsStateError);
      expect(protection.isEnabled, isFalse);
      expect(client.secureScreenCalls, isEmpty);

      await protection.enter('transfer');
      expect(protection.isEnabled, isTrue);
      expect(protection.screens, <String>{'cardDetails', 'transfer'});
    });

    test('a screen that enters and leaves in one tick never turns the flag on',
        () async {
      // The platform work is queued and reads the screen list when it runs, so a
      // route that is pushed and popped before the next microtask costs nothing
      // and cannot leave the flag on behind an empty list.
      final enter = protection.enter('cardDetails');
      final leave = protection.leave('cardDetails');
      await Future.wait<void>(<Future<void>>[enter, leave]);

      expect(protection.isProtecting, isFalse);
      expect(protection.isEnabled, isFalse);
      expect(client.secureScreenCalls, isEmpty);
    });
  });
}
