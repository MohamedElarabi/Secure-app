import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app/guard.dart';
import 'package:secure_app_demo/guard/policy.dart';

/// Answers like the plugin does, without a platform channel.
class FakeGuardClient implements GuardClient {
  FakeGuardClient(
      {this.signals = const <IntegritySignal>[],
      this.vpn,
      this.captured,
      this.isAvailable = true});

  final List<IntegritySignal> signals;
  final bool? vpn;
  final bool? captured;
  final bool isAvailable;
  final StreamController<ScreenshotEvent> controller =
      StreamController<ScreenshotEvent>.broadcast();

  @override
  Future<bool> get available => Future<bool>.value(isAvailable);

  @override
  Future<List<IntegritySignal>> nativeIntegritySignals() async => signals;

  @override
  Future<bool?> nativeVpnActive() async => vpn;

  @override
  Future<void> setSecureScreen(bool enabled) async {}

  @override
  Future<bool?> isScreenCaptured() async => captured;

  @override
  Stream<ScreenshotEvent> get screenshots => controller.stream;
}

const IntegritySignal rootSignal = IntegritySignal(
    name: 'su-path', source: 'android', detail: '/system/bin/su');

void main() {
  test('the policies share one feature table', () {
    expect(DemoSecurityPolicies.production().featureNames,
        DemoSecurityPolicies.staging().featureNames);
    expect(DemoSecurityPolicies.production().featureNames,
        DemoSecurityPolicies.test().featureNames);
    expect(DemoSecurityPolicies.production().featureNames,
        <String>['cardDetails', 'transfer']);
  });

  test('test keeps everything online on a rooted QA device', () async {
    final client =
        FakeGuardClient(signals: const <IntegritySignal>[rootSignal]);

    final test =
        await DemoSecurityPolicies.guard(DemoSecurityPolicies.test(), client)
            .evaluate();
    expect(test.environment, GuardEnvironment.test);
    expect(test.blocked, isFalse);
    expect(test.restricted, isFalse);
    expect(test.warned, isTrue);
    expect(test.allows('transfer'), isTrue);
    expect(test.allows('cardDetails'), isTrue);
  });

  test('production stops on root and staging keeps the session', () async {
    final client =
        FakeGuardClient(signals: const <IntegritySignal>[rootSignal]);

    final production = await DemoSecurityPolicies.guard(
            DemoSecurityPolicies.production(), client)
        .evaluate();
    expect(production.blocked, isTrue);
    expect(production.verdictFor(Threat.root).reason, contains('su-path'));

    final staging =
        await DemoSecurityPolicies.guard(DemoSecurityPolicies.staging(), client)
            .evaluate();
    expect(staging.blocked, isFalse);
    expect(staging.restricted, isTrue);
    expect(staging.allows('transfer'), isFalse);
  });

  test('a VPN takes the money screens offline in production and not in staging',
      () async {
    final client = FakeGuardClient(vpn: true);

    final production = await DemoSecurityPolicies.guard(
            DemoSecurityPolicies.production(), client)
        .evaluate();
    expect(production.blocked, isFalse);
    expect(production.warned, isFalse);
    expect(production.allows('transfer'), isFalse);
    expect(production.allows('cardDetails'), isFalse);

    final staging =
        await DemoSecurityPolicies.guard(DemoSecurityPolicies.staging(), client)
            .evaluate();
    expect(staging.allows('transfer'), isTrue);
    expect(staging.allows('cardDetails'), isTrue);
  });

  test('staging-eu decides on the app\'s own threat', () async {
    final guard = DemoSecurityPolicies.guard(
      DemoSecurityPolicies.stagingEu(),
      FakeGuardClient(),
      signals: const <IntegritySignal>[
        IntegritySignal(
            name: DemoSecurityPolicies.overlaySignal, source: 'demo'),
      ],
    );
    final decision = await guard.evaluate();

    expect(decision.name, 'staging-eu');
    expect(decision.environment, isNull);
    expect(decision.blocked, isTrue);
    expect(
        decision.verdictFor(DemoSecurityPolicies.cardSkimmer).detected, isTrue);
    expect(decision.verdictFor(DemoSecurityPolicies.cardSkimmer).action,
        ThreatAction.block);
    // A threat staging-eu does not name gets the fallback it declared.
    expect(decision.verdictFor(Threat.hooking).action, ThreatAction.warn);
    expect(decision.verdictFor(Threat.emulator).action, ThreatAction.warn);
  });

  test('staging-eu takes the money screens offline on a VPN', () async {
    final decision = await DemoSecurityPolicies.guard(
      DemoSecurityPolicies.stagingEu(),
      FakeGuardClient(vpn: true),
    ).evaluate();

    expect(decision.blocked, isFalse);
    expect(decision.allows('transfer'), isFalse);
    expect(decision.allows('cardDetails'), isFalse);
  });

  test('a screenshot keeps cardDetails offline for the rest of the session',
      () async {
    final client = FakeGuardClient();
    final guard =
        DemoSecurityPolicies.guard(DemoSecurityPolicies.production(), client);

    expect((await guard.evaluate()).allows('cardDetails'), isTrue);

    final decisions = <ThreatDecision>[];
    final subscription = guard.watch().listen(decisions.add);
    for (var i = 0; i < 400 && decisions.isEmpty; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    client.controller.add(const ScreenshotEvent(type: 'screenshot'));
    for (var i = 0; i < 400 && decisions.length < 2; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 5));
    }
    await subscription.cancel();

    expect(decisions.length, 2);
    expect(decisions.last.allows('cardDetails'), isFalse);
    expect(decisions.last.allows('transfer'), isTrue);

    guard.clearScreenshots();
    expect((await guard.evaluate()).allows('cardDetails'), isTrue);
  });
}
