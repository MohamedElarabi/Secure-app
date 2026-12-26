import 'dart:async';

import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app/guard.dart';

/// Records the platform calls the widget makes, without a platform channel.
class FakeGuardClient implements GuardClient {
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
  Future<void> setSecureScreen(bool enabled) async =>
      secureScreenCalls.add(enabled);

  @override
  Future<bool?> isScreenCaptured() async => null;

  @override
  Stream<ScreenshotEvent> get screenshots => controller.stream;
}

/// The widget tree needs a Directionality for a Text; nothing here needs a
/// MaterialApp, and this keeps the test to the widget under test.
Widget wrap(Widget child) => Directionality(
      textDirection: TextDirection.ltr,
      child: child,
    );

/// Built inside each test body, not in `setUp`: a `setUp` runs outside the
/// test's fake-async zone, and a future created there never completes inside it.
({FakeGuardClient client, ScreenProtection protection}) make() {
  final client = FakeGuardClient();
  return (
    client: client,
    protection: ScreenProtection(guard: ScreenGuard(client: client))
  );
}

void main() {
  testWidgets('a SecureScreen protects while it is in the tree',
      (tester) async {
    final (:client, :protection) = make();
    await tester.pumpWidget(wrap(SecureScreen(
      name: 'cardDetails',
      protection: protection,
      child: const Text('card details'),
    )));
    await tester.pumpAndSettle();

    expect(find.text('card details'), findsOneWidget);
    expect(client.secureScreenCalls, <bool>[true]);
    expect(protection.screens, <String>{'cardDetails'});

    await tester.pumpWidget(const SizedBox());
    await tester.pumpAndSettle();

    expect(client.secureScreenCalls, <bool>[true, false]);
    expect(protection.isProtecting, isFalse);
  });

  testWidgets('two protected screens keep it on until the last one leaves',
      (tester) async {
    final (:client, :protection) = make();
    await tester.pumpWidget(wrap(Column(children: <Widget>[
      // Keys, so removing the first child disposes it instead of turning the
      // second child into it by position.
      SecureScreen(
          key: const ValueKey<String>('cardDetails'),
          name: 'cardDetails',
          protection: protection,
          child: const Text('a')),
      SecureScreen(
          key: const ValueKey<String>('transfer'),
          name: 'transfer',
          protection: protection,
          child: const Text('b')),
    ])));
    await tester.pumpAndSettle();
    expect(protection.screens, <String>{'cardDetails', 'transfer'});
    expect(client.secureScreenCalls, <bool>[true]);

    await tester.pumpWidget(wrap(Column(children: <Widget>[
      SecureScreen(
          key: const ValueKey<String>('transfer'),
          name: 'transfer',
          protection: protection,
          child: const Text('b')),
    ])));
    await tester.pumpAndSettle();
    expect(protection.screens, <String>{'transfer'});
    expect(protection.isEnabled, isTrue);

    await tester.pumpWidget(const SizedBox());
    await tester.pumpAndSettle();
    expect(client.secureScreenCalls, <bool>[true, false]);
  });

  testWidgets('renaming the screen keeps the protection on', (tester) async {
    final (:client, :protection) = make();
    await tester.pumpWidget(wrap(SecureScreen(
      name: 'transfer',
      protection: protection,
      child: const Text('one'),
    )));
    await tester.pumpAndSettle();

    await tester.pumpWidget(wrap(SecureScreen(
      name: 'transferConfirm',
      protection: protection,
      child: const Text('two'),
    )));
    await tester.pumpAndSettle();

    expect(protection.screens, <String>{'transferConfirm'});
    expect(protection.isEnabled, isTrue);
    // One on, and no off-and-on in between.
    expect(client.secureScreenCalls, <bool>[true]);
  });
}
