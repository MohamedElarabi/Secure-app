import 'dart:async';

// The policy engine is pure Dart: these tests run under plain `dart test`, with
// a fake client in place of the platform channels.
import 'package:secure_app/src/guard/guard_client.dart';
import 'package:secure_app/src/guard/threat_decision.dart';
import 'package:secure_app/src/guard/threat_guard.dart';
import 'package:secure_app/src/guard/threat_policy.dart';
import 'package:secure_app/src/guard/threat_report.dart';
import 'package:test/test.dart';

class FakeGuardClient implements GuardClient {
  FakeGuardClient({
    this.signals = const <IntegritySignal>[],
    this.isAvailable = true,
    this.captured,
    this.vpn,
  });

  List<IntegritySignal> signals;
  bool isAvailable;
  bool? captured;
  bool? vpn;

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

/// Polls until [condition] holds, so a stream test does not depend on a fixed
/// sleep.
Future<void> waitFor(bool Function() condition, {String? because}) async {
  for (var i = 0; i < 400; i++) {
    if (condition()) return;
    await Future<void>.delayed(const Duration(milliseconds: 5));
  }
  fail('timed out waiting${because == null ? '' : ' for $because'}');
}

ThreatDecision decide(ThreatPolicy policy, ThreatReport report) =>
    ThreatDecision.of(policy: policy, report: report);

ThreatReport reportWith(Threat threat) => ThreatReport()..mark(threat);

void main() {
  group('environment defaults', () {
    test('every environment answers for every threat', () {
      for (final environment in GuardEnvironment.values) {
        final table = ThreatPolicy.defaults[environment];
        expect(table, isNotNull, reason: '${environment.name} has no defaults');
        for (final threat in Threat.values) {
          expect(table!.containsKey(threat), isTrue,
              reason: '${environment.name} has no default for ${threat.id}');
        }
      }
    });

    test('production stops on root, hooking, a debugger and tampering', () {
      final policy = ThreatPolicy.production();
      expect(policy.environment, GuardEnvironment.production);
      expect(policy.actionFor(Threat.root), ThreatAction.block);
      expect(policy.actionFor(Threat.hooking), ThreatAction.block);
      expect(policy.actionFor(Threat.debugger), ThreatAction.block);
      expect(policy.actionFor(Threat.integrity), ThreatAction.block);
    });

    test(
        'production restricts on an emulator and on screen capture, and only warns on a VPN',
        () {
      final policy = ThreatPolicy.production();
      expect(policy.actionFor(Threat.emulator), ThreatAction.restrict);
      expect(policy.actionFor(Threat.screenshot), ThreatAction.restrict);
      expect(policy.actionFor(Threat.screenRecording), ThreatAction.restrict);
      expect(policy.actionFor(Threat.vpn), ThreatAction.warn);
    });

    test('staging never stops the app', () {
      final policy = ThreatPolicy.staging();
      for (final threat in Threat.values) {
        expect(policy.actionFor(threat), isNot(ThreatAction.block),
            reason: threat.id);
        expect(policy.actionFor(threat), isNot(ThreatAction.restrict),
            reason: threat.id);
      }
      expect(policy.actionFor(Threat.root), ThreatAction.warn);
      expect(policy.actionFor(Threat.integrity), ThreatAction.warn);
      expect(policy.actionFor(Threat.emulator), ThreatAction.allow);
      expect(policy.actionFor(Threat.vpn), ThreatAction.allow);
      expect(policy.actionFor(Threat.screenshot), ThreatAction.log);
    });

    test('test never stops the app and allows a QA debugger and emulator', () {
      final policy = ThreatPolicy.test();
      expect(policy.environment, GuardEnvironment.test);
      for (final threat in Threat.values) {
        expect(policy.actionFor(threat), isNot(ThreatAction.block),
            reason: threat.id);
        expect(policy.actionFor(threat), isNot(ThreatAction.restrict),
            reason: threat.id);
      }
      expect(policy.actionFor(Threat.debugger), ThreatAction.allow);
      expect(policy.actionFor(Threat.emulator), ThreatAction.allow);
      expect(policy.actionFor(Threat.root), ThreatAction.warn);
      expect(policy.actionFor(Threat.hooking), ThreatAction.warn);
      expect(policy.actionFor(Threat.integrity), ThreatAction.warn);
      expect(policy.actionFor(Threat.screenshot), ThreatAction.log);
      expect(policy.actionFor(Threat.screenRecording), ThreatAction.log);
    });

    test('development allows everything', () {
      final policy = ThreatPolicy.development();
      for (final threat in Threat.values) {
        expect(policy.actionFor(threat), ThreatAction.allow, reason: threat.id);
      }
    });

    test('forEnvironment and the named constructors agree', () {
      for (final environment in GuardEnvironment.values) {
        final fromFactory = ThreatPolicy.forEnvironment(environment);
        expect(fromFactory.actions, ThreatPolicy.defaults[environment]);
      }
      expect(ThreatPolicy.forEnvironment(GuardEnvironment.production).actions,
          ThreatPolicy.production().actions);
    });

    test('the ids are stable and unique', () {
      final ids = Threat.values.map((threat) => threat.id).toList();
      expect(ids.toSet().length, ids.length);
      expect(Threat.byId('screen-recording'), Threat.screenRecording);
      expect(Threat.byId('nope'), isNull);
      expect(GuardEnvironment.byName('staging'), GuardEnvironment.staging);
      expect(GuardEnvironment.byName('nope'), isNull);
    });
  });

  group('policy', () {
    test('an override wins over the default and leaves the rest alone', () {
      final policy =
          ThreatPolicy.production().withAction(Threat.vpn, ThreatAction.block);
      expect(policy.actionFor(Threat.vpn), ThreatAction.block);
      expect(policy.actionFor(Threat.root), ThreatAction.block);
      expect(policy.actionFor(Threat.screenshot), ThreatAction.restrict);
      expect(policy.environment, GuardEnvironment.production);
    });

    test('withAction and restrictFeature both keep the other half', () {
      final policy = ThreatPolicy.production()
          .restrictFeature('transfer', when: <Threat>{Threat.vpn}).withAction(
              Threat.vpn, ThreatAction.restrict);
      expect(policy.actionFor(Threat.vpn), ThreatAction.restrict);
      expect(policy.threatsFor('transfer'), <Threat>{Threat.vpn});
    });

    test('restrictFeature adds to what a feature already had', () {
      final policy = ThreatPolicy.production().restrictFeature('transfer',
          when: <Threat>{
            Threat.vpn
          }).restrictFeature('transfer', when: <Threat>{Threat.root});
      expect(policy.threatsFor('transfer'), <Threat>{Threat.root, Threat.vpn});
      expect(policy.featureNames, <String>['transfer']);
    });

    test('a feature the policy never mentions has no threats', () {
      expect(ThreatPolicy.production().threatsFor('kycUpload'), isEmpty);
    });

    test('toJson lists every threat and the feature table', () {
      final json = ThreatPolicy.production()
          .restrictFeature('transfer', when: <Threat>{Threat.vpn}).toJson();
      expect(json['name'], 'production');
      expect(json['fallback'], 'allow');
      final actions = json['actions']! as Map<String, String>;
      expect(actions.length, Threat.values.length);
      expect(actions['root'], 'block');
      expect(json['features'], <String, List<String>>{
        'transfer': <String>['vpn'],
      });
    });
  });

  group('custom policy', () {
    test('a name of your own, and a fallback for what the map does not name',
        () {
      final policy = ThreatPolicy.custom(
        name: 'staging-eu',
        actions: <Threat, ThreatAction>{Threat.root: ThreatAction.block},
        fallback: ThreatAction.warn,
      );
      expect(policy.name, 'staging-eu');
      expect(policy.environment, isNull);
      expect(policy.fallback, ThreatAction.warn);
      expect(policy.actionFor(Threat.root), ThreatAction.block);
      expect(policy.actionFor(Threat.vpn), ThreatAction.warn);
      expect(policy.named, <Threat>{Threat.root});
      expect(policy.resolved.length, Threat.values.length);
    });

    test('the fallback defaults to allow, so a forgotten threat does not block',
        () {
      final policy = ThreatPolicy.custom(
        name: 'pilot',
        actions: <Threat, ThreatAction>{Threat.root: ThreatAction.block},
      );
      expect(policy.fallback, ThreatAction.allow);
      expect(policy.actionFor(Threat.hooking), ThreatAction.allow);

      final decision = decide(policy, reportWith(Threat.hooking));
      expect(decision.blocked, isFalse);
      expect(decision.detected.single.threat, Threat.hooking);
      expect(decision.detected.single.action, ThreatAction.allow);
    });

    test('a fallback of block fails closed', () {
      final policy = ThreatPolicy.custom(
        name: 'locked-down',
        actions: <Threat, ThreatAction>{Threat.vpn: ThreatAction.allow},
        fallback: ThreatAction.block,
      );
      expect(decide(policy, reportWith(Threat.emulator)).blocked, isTrue);
      expect(decide(policy, reportWith(Threat.vpn)).blocked, isFalse);
    });

    test(
        'a custom policy names its own features and restricts on its own threats',
        () {
      final policy = ThreatPolicy.custom(
        name: 'pilot',
        actions: <Threat, ThreatAction>{Threat.vpn: ThreatAction.restrict},
        fallback: ThreatAction.warn,
        features: <String, Set<Threat>>{
          'transfer': <Threat>{Threat.vpn},
        },
      );
      final decision = decide(policy, reportWith(Threat.vpn));
      expect(decision.allows('transfer'), isFalse);
      expect(decision.summary, startsWith('pilot: '));
    });

    test('withAction works on a custom policy and keeps everything else', () {
      final policy = ThreatPolicy.custom(
        name: 'pilot',
        actions: <Threat, ThreatAction>{Threat.vpn: ThreatAction.allow},
        fallback: ThreatAction.log,
        features: <String, Set<Threat>>{
          'transfer': <Threat>{Threat.vpn},
        },
      ).withAction(Threat.vpn, ThreatAction.restrict);

      expect(policy.name, 'pilot');
      expect(policy.fallback, ThreatAction.log);
      expect(policy.actionFor(Threat.vpn), ThreatAction.restrict);
      expect(policy.actionFor(Threat.root), ThreatAction.log);
      expect(policy.threatsFor('transfer'), <Threat>{Threat.vpn});
      expect(
          decide(policy, reportWith(Threat.vpn)).allows('transfer'), isFalse);
    });

    test('a custom name that matches an environment reports that environment',
        () {
      final policy = ThreatPolicy.custom(
          name: 'staging', actions: <Threat, ThreatAction>{});
      expect(policy.environment, GuardEnvironment.staging);
    });

    test('an empty name is refused', () {
      expect(
        () =>
            ThreatPolicy.custom(name: '  ', actions: <Threat, ThreatAction>{}),
        throwsArgumentError,
      );
    });

    test('fromJson and toJson round trip, features included', () {
      final policy = ThreatPolicy.fromJson(<String, Object?>{
        'name': 'pilot',
        'fallback': 'warn',
        'actions': <String, Object?>{'root': 'block', 'vpn': 'restrict'},
        'features': <String, Object?>{
          'transfer': <String>['root', 'vpn'],
        },
      });
      expect(policy.name, 'pilot');
      expect(policy.actionFor(Threat.root), ThreatAction.block);
      expect(policy.actionFor(Threat.vpn), ThreatAction.restrict);
      expect(policy.actionFor(Threat.debugger), ThreatAction.warn);
      expect(policy.threatsFor('transfer'), <Threat>{Threat.root, Threat.vpn});

      final again = ThreatPolicy.fromJson(policy.toJson());
      expect(again.name, policy.name);
      expect(again.actions, policy.actions);
      expect(again.fallback, policy.fallback);
      expect(again.features, policy.features);
      expect(again.toJson(), policy.toJson());
    });

    test('a built-in policy survives the same round trip', () {
      final policy = ThreatPolicy.production();
      final again = ThreatPolicy.fromJson(policy.toJson());
      expect(again.actions, policy.actions);
      expect(again.environment, GuardEnvironment.production);
    });

    test('fromJson refuses what it cannot read instead of guessing', () {
      Map<String, Object?> base() => <String, Object?>{
            'name': 'x',
            'fallback': 'warn',
            'actions': <String, Object?>{},
          };

      expect(() => ThreatPolicy.fromJson(<String, Object?>{}),
          throwsFormatException);
      expect(() => ThreatPolicy.fromJson(base()..remove('fallback')),
          throwsFormatException);
      // A threat id this package does not know is the app's own threat, not an
      // error: the policy names it and it gets the fallback for everything else.
      final declared = ThreatPolicy.fromJson(
          base()..['actions'] = <String, Object?>{'card-skimmer': 'block'});
      expect(declared.actionFor(const Threat('card-skimmer', 'x')),
          ThreatAction.block);
      expect(
        () => ThreatPolicy.fromJson(
            base()..['actions'] = <String, Object?>{'root': 'explode'}),
        throwsFormatException,
      );
      expect(
        () => ThreatPolicy.fromJson(base()..['fallback'] = 'explode'),
        throwsFormatException,
      );
      final withOwnFeature = ThreatPolicy.fromJson(base()
        ..['features'] = <String, Object?>{
          'transfer': <String>['nope']
        });
      expect(withOwnFeature.threatsFor('transfer'),
          <Threat>{const Threat('nope', 'nope')});
    });
  });

  group('extensible threats', () {
    test('a threat you declare is the same threat as the one with that id', () {
      const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');
      expect(cardSkimmer, const Threat('card-skimmer', 'anything'));
      expect(cardSkimmer.hashCode, const Threat('card-skimmer', 'x').hashCode);
      expect(const Threat('root', 'anything'), Threat.root);
      expect(Threat.root, isNot(Threat.vpn));
      expect(cardSkimmer.toString(), 'card-skimmer');
      expect(cardSkimmer.label, 'a skimming overlay');
    });

    test('the map behaves like a map over an enum', () {
      const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');
      final map = <Threat, ThreatAction>{cardSkimmer: ThreatAction.block};
      expect(map[const Threat('card-skimmer', 'x')], ThreatAction.block);
    });

    test('Threat.named keeps the built-ins and makes the rest', () {
      expect(Threat.named('root'), same(Threat.root));
      expect(Threat.named('card-skimmer'),
          const Threat('card-skimmer', 'card-skimmer'));
      expect(Threat.byId('card-skimmer'), isNull);
    });

    test('a custom threat gets the policy fallback, and is in the decision',
        () {
      const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');
      final policy = ThreatPolicy.custom(
        name: 'pilot',
        actions: <Threat, ThreatAction>{cardSkimmer: ThreatAction.block},
        fallback: ThreatAction.warn,
      );
      expect(policy.resolved.containsKey(cardSkimmer), isTrue);
      expect(policy.actionFor(cardSkimmer), ThreatAction.block);

      final decision =
          decide(policy, ThreatReport()..mark(cardSkimmer, detail: 'overlay'));
      expect(decision.blocked, isTrue);
      expect(decision.verdictFor(cardSkimmer).detected, isTrue);
      expect(decision.verdictFor(cardSkimmer).action, ThreatAction.block);
      expect(decision.verdicts.length, Threat.values.length + 1);
      expect(decision.summary, contains('card-skimmer block'));
    });

    test('a threat the decision never saw gets the fallback, not an error', () {
      final decision = decide(ThreatPolicy.production(), ThreatReport());
      final verdict = decision.verdictFor(const Threat('never-seen', 'x'));
      expect(verdict.detected, isFalse);
      expect(verdict.action, ThreatAction.allow);
      expect(decision.blocked, isFalse);
    });

    test('a custom threat can be named in a feature rule', () {
      const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');
      final policy = ThreatPolicy.custom(
        name: 'pilot',
        actions: <Threat, ThreatAction>{cardSkimmer: ThreatAction.restrict},
        features: <String, Set<Threat>>{
          'transfer': <Threat>{cardSkimmer},
        },
      );
      expect(
          decide(policy, ThreatReport()..mark(cardSkimmer)).allows('transfer'),
          isFalse);
    });

    test('the README example does what the README says', () {
      const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');
      final policy = ThreatPolicy.custom(
        name: 'staging-eu',
        actions: <Threat, ThreatAction>{
          Threat.root: ThreatAction.block,
          Threat.vpn: ThreatAction.restrict,
          cardSkimmer: ThreatAction.block,
        },
        fallback: ThreatAction.warn,
        features: <String, Set<Threat>>{
          'transfer': <Threat>{Threat.vpn},
        },
      );
      final report = ThreatReport()
        ..mark(cardSkimmer, detail: 'overlay over the pay button')
        ..mark(Threat.vpn);
      final decision = ThreatDecision.of(policy: policy, report: report);

      expect(decision.blocked, isTrue);
      expect(decision.allows('transfer'), isFalse);
      expect(decision.verdictFor(Threat.hooking).action, ThreatAction.warn);
      expect(decision.name, 'staging-eu');
      expect(decision.environment, isNull);
    });

    test('a signal can be mapped to a custom threat', () {
      const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');
      final report = ThreatReport(
          signalThreats: <String, Threat>{'overlay-found': cardSkimmer})
        ..add(const IntegritySignal(name: 'overlay-found', source: 'app'));
      expect(report.fired(cardSkimmer), isTrue);
      expect(report.unmappedNames, isEmpty);
    });
  });

  group('signal to threat', () {
    test('the names this package emits land on the right threat', () {
      final report = ThreatReport()
        ..add(const IntegritySignal(
            name: 'su-path', source: 'android', detail: '/system/bin/su'))
        ..add(const IntegritySignal(name: 'test-keys', source: 'android'))
        ..add(const IntegritySignal(
            name: 'jailbreak-path',
            source: 'ios',
            detail: '/Applications/Cydia.app'))
        ..add(const IntegritySignal(
            name: 'emulator-fingerprint', source: 'android'))
        ..add(const IntegritySignal(name: 'frida-module', source: 'custom'))
        ..add(
            const IntegritySignal(name: 'debugger-attached', source: 'custom'))
        ..add(const IntegritySignal(name: 'vpn-transport', source: 'native'));

      expect(report.fired(Threat.root), isTrue);
      expect(report.signalsFor(Threat.root).length, 3);
      expect(report.fired(Threat.emulator), isTrue);
      expect(report.fired(Threat.hooking), isTrue);
      expect(report.fired(Threat.debugger), isTrue);
      expect(report.fired(Threat.vpn), isTrue);
      expect(report.unmappedNames, isEmpty);
    });

    test('an unknown name is not dropped: it is tampering, and it is listed',
        () {
      final report = ThreatReport()
        ..add(const IntegritySignal(name: 'my-own-detector', source: 'app'));
      expect(report.fired(Threat.integrity), isTrue);
      expect(report.unmappedNames, <String>{'my-own-detector'});
      expect(
          report.signalsFor(Threat.integrity).single.name, 'my-own-detector');
    });

    test('a caller can remap a name', () {
      final report = ThreatReport(
          signalThreats: <String, Threat>{'my-own-detector': Threat.debugger})
        ..add(const IntegritySignal(name: 'my-own-detector', source: 'app'));
      expect(report.fired(Threat.debugger), isTrue);
      expect(report.fired(Threat.integrity), isFalse);
      expect(report.unmappedNames, isEmpty);
    });

    test('a marked threat fires without a signal object of its own', () {
      final report = ThreatReport()
        ..mark(Threat.screenshot, detail: 'taken at 12:04');
      expect(report.fired(Threat.screenshot), isTrue);
      expect(report.unmappedNames, isEmpty);
    });

    test('fromIntegrity keeps the sources that could not answer', () {
      const result = DeviceIntegrityResult(
        compromised: true,
        signals: <IntegritySignal>[
          IntegritySignal(
              name: 'su-path', source: 'dart', detail: '/system/bin/su')
        ],
        sources: <String>['dart'],
        unavailable: <String>[
          'native: the plugin is not registered in this app'
        ],
      );
      final report = ThreatReport.fromIntegrity(result);
      expect(report.fired(Threat.root), isTrue);
      expect(report.unchecked.single, contains('not registered'));
    });

    test('both developer signals are the developer threat, not tampering', () {
      final report = ThreatReport()
        ..add(const IntegritySignal(
            name: 'usb-debugging',
            source: 'android',
            detail: 'Settings.Global.ADB_ENABLED is 1: USB debugging is on'))
        ..add(const IntegritySignal(
            name: 'developer-options',
            source: 'android',
            detail: 'Settings.Global.DEVELOPMENT_SETTINGS_ENABLED is 1'));

      expect(report.fired(Threat.developer), isTrue);
      expect(report.fired(Threat.integrity), isFalse);
      expect(report.unmappedNames, isEmpty);
      expect(
          report
              .signalsFor(Threat.developer)
              .map((signal) => signal.name)
              .toSet(),
          <String>{'usb-debugging', 'developer-options'});
    });

    test('merge adds both sides', () {
      final merged = ThreatReport()
        ..mark(Threat.root)
        ..merge(ThreatReport()..mark(Threat.vpn))
        ..merge(ThreatReport()..addUnchecked(<String>['native: silent']));
      expect(merged.threats, <Threat>{Threat.root, Threat.vpn});
      expect(merged.unchecked.single, 'native: silent');
    });
  });

  group('decision', () {
    test('each action produces its own outcome', () {
      for (final action in ThreatAction.values) {
        final policy = ThreatPolicy.production()
            .withAction(Threat.root, action)
            .restrictFeature('transfer', when: <Threat>{Threat.root});
        final decision = decide(policy, reportWith(Threat.root));

        expect(decision.blocked, action == ThreatAction.block,
            reason: 'blocked for ${action.name}');
        expect(decision.warned, action == ThreatAction.warn,
            reason: 'warned for ${action.name}');
        expect(decision.restricted, action == ThreatAction.restrict,
            reason: 'restricted for ${action.name}');
        final offline =
            action == ThreatAction.restrict || action == ThreatAction.block;
        expect(decision.allows('transfer'), !offline,
            reason: 'allows for ${action.name}');
        expect(decision.verdictFor(Threat.root).action, action);
        expect(decision.verdictFor(Threat.root).detected, isTrue);
      }
    });

    test('a threat that did not fire changes nothing', () {
      final policy = ThreatPolicy.production()
          .restrictFeature('transfer', when: <Threat>{Threat.vpn});
      final decision = decide(policy, ThreatReport());
      expect(decision.blocked, isFalse);
      expect(decision.warned, isFalse);
      expect(decision.restricted, isFalse);
      expect(decision.allows('transfer'), isTrue);
      expect(decision.detected, isEmpty);
      expect(decision.summary, contains('nothing detected'));
      expect(decision.verdicts.length, Threat.values.length);
    });

    test('restrict without a named feature still reports restricted', () {
      final decision =
          decide(ThreatPolicy.production(), reportWith(Threat.emulator));
      expect(decision.restricted, isTrue);
      expect(decision.restrictedFeatures, isEmpty);
      expect(decision.allows('anything'), isTrue);
    });

    test(
        'a feature named for two threats stays offline while either is detected',
        () {
      final policy = ThreatPolicy.production()
          .withAction(Threat.vpn, ThreatAction.restrict)
          .withAction(Threat.emulator, ThreatAction.restrict)
          .restrictFeature('transfer',
              when: <Threat>{Threat.vpn, Threat.emulator});
      expect(
          decide(policy, reportWith(Threat.vpn)).allows('transfer'), isFalse);
      expect(decide(policy, reportWith(Threat.emulator)).allows('transfer'),
          isFalse);
      expect(
          decide(policy, reportWith(Threat.root)).allows('transfer'), isTrue);
    });

    test('checks that could not answer are in the decision, not lost', () {
      final report = ThreatReport()
        ..addUnchecked(
            <String>['native: the plugin is not registered in this app']);
      final decision = decide(ThreatPolicy.production(), report);
      expect(decision.unchecked.single, contains('not registered'));
      expect(decision.summary, contains('could not answer'));
    });

    test('the summary names the threat and the action', () {
      final policy = ThreatPolicy.production()
          .restrictFeature('transfer', when: <Threat>{Threat.root});
      final decision = decide(policy, reportWith(Threat.root));
      expect(decision.summary, contains('root block'));
      expect(decision.summary, contains('offline: transfer'));
    });

    test('a feature named for a threat that only warns stays available', () {
      // Naming a feature is half the rule: the threat's action has to restrict
      // or block for the feature to go offline. That is what lets one feature
      // table serve every environment.
      final policy =
          ThreatPolicy.production().restrictFeature('transfer', when: <Threat>{
        Threat.vpn,
      });
      expect(policy.actionFor(Threat.vpn), ThreatAction.warn);
      expect(decide(policy, reportWith(Threat.vpn)).allows('transfer'), isTrue);
      final strict = policy.withAction(Threat.vpn, ThreatAction.restrict);
      expect(
          decide(strict, reportWith(Threat.vpn)).allows('transfer'), isFalse);
    });

    test('toJson carries every verdict and every named feature', () {
      final policy = ThreatPolicy.staging()
          .withAction(Threat.vpn, ThreatAction.restrict)
          .restrictFeature('transfer', when: <Threat>{
        Threat.vpn
      }).restrictFeature('cardDetails', when: <Threat>{Threat.root});
      final json = decide(policy, reportWith(Threat.vpn)).toJson();
      expect(json['name'], 'staging');
      expect(json['blocked'], isFalse);
      expect((json['verdicts']! as List<Object?>).length, Threat.values.length);
      expect(json['features'],
          <String, bool>{'cardDetails': true, 'transfer': false});
    });
  });

  group('ThreatGuard', () {
    test('a root signal stops a production build and only warns a staging one',
        () async {
      final client = FakeGuardClient(
        signals: const <IntegritySignal>[
          IntegritySignal(
              name: 'su-path', source: 'android', detail: '/system/bin/su')
        ],
      );

      final production =
          await ThreatGuard(policy: ThreatPolicy.production(), client: client)
              .evaluate();
      expect(production.blocked, isTrue);
      expect(production.verdictFor(Threat.root).detected, isTrue);
      expect(production.verdictFor(Threat.root).reason, contains('su-path'));

      final staging =
          await ThreatGuard(policy: ThreatPolicy.staging(), client: client)
              .evaluate();
      expect(staging.blocked, isFalse);
      expect(staging.warned, isTrue);
    });

    test('a VPN takes the named feature offline when the policy says restrict',
        () async {
      final client = FakeGuardClient(vpn: true);
      final policy = ThreatPolicy.production()
          .withAction(Threat.vpn, ThreatAction.restrict)
          .restrictFeature('transfer', when: <Threat>{
        Threat.vpn
      }).restrictFeature('cardDetails', when: <Threat>{Threat.root});

      final decision =
          await ThreatGuard(policy: policy, client: client).evaluate();
      expect(decision.verdictFor(Threat.vpn).detected, isTrue);
      expect(decision.allows('transfer'), isFalse);
      expect(decision.allows('cardDetails'), isTrue);
    });

    test('screen recording is a threat when the platform says so', () async {
      final decision = await ThreatGuard(
              policy: ThreatPolicy.production(),
              client: FakeGuardClient(captured: true))
          .evaluate();
      expect(decision.verdictFor(Threat.screenRecording).detected, isTrue);
      expect(decision.restricted, isTrue);
    });

    test('developer options are logged in production, not a hard stop',
        () async {
      final client = FakeGuardClient(
        signals: const <IntegritySignal>[
          IntegritySignal(
              name: 'usb-debugging',
              source: 'android',
              detail: 'Settings.Global.ADB_ENABLED is 1: USB debugging is on')
        ],
      );
      final decision =
          await ThreatGuard(policy: ThreatPolicy.production(), client: client)
              .evaluate();

      expect(decision.verdictFor(Threat.developer).detected, isTrue);
      expect(decision.blocked, isFalse);
      expect(decision.warned, isFalse);
      expect(ThreatPolicy.production().actionFor(Threat.developer),
          ThreatAction.log);
    });

    test('an app can still restrict a feature on it without new plumbing',
        () async {
      final client = FakeGuardClient(
        signals: const <IntegritySignal>[
          IntegritySignal(
              name: 'usb-debugging', source: 'android', detail: 'ADB_ENABLED')
        ],
      );
      final policy = ThreatPolicy.production()
          .withAction(Threat.developer, ThreatAction.restrict)
          .restrictFeature('transfer', when: <Threat>{Threat.developer});
      final decision =
          await ThreatGuard(policy: policy, client: client).evaluate();

      expect(decision.allows('transfer'), isFalse);
      expect(decision.blocked, isFalse,
          reason: 'restricting a feature is not stopping the app');
    });

    test('a platform that cannot say is unchecked, not clean', () async {
      final decision = await ThreatGuard(
              policy: ThreatPolicy.production(),
              client: FakeGuardClient(captured: null))
          .evaluate();
      expect(decision.verdictFor(Threat.screenRecording).detected, isFalse);
      expect(decision.unchecked.any((line) => line.contains('cannot say')),
          isTrue);
    });

    test('an unregistered plugin is unchecked, and nothing fires', () async {
      final decision = await ThreatGuard(
              policy: ThreatPolicy.production(),
              client: FakeGuardClient(isAvailable: false))
          .evaluate();
      expect(decision.unchecked.any((line) => line.contains('not registered')),
          isTrue);
      expect(decision.blocked, isFalse);
    });

    test(
        'without a client the Dart side still answers and the rest is unchecked',
        () async {
      final decision =
          await ThreatGuard(policy: ThreatPolicy.production()).evaluate();
      expect(
          decision.unchecked
              .any((line) => line.contains('no client was configured')),
          isTrue);
      expect(decision.blocked, isFalse);
    });

    test('a signal from the app\'s own detector reaches the policy', () async {
      const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');
      final policy = ThreatPolicy.custom(
        name: 'staging-eu',
        actions: <Threat, ThreatAction>{cardSkimmer: ThreatAction.block},
        fallback: ThreatAction.allow,
      );
      final guard = ThreatGuard(
        policy: policy,
        client: FakeGuardClient(),
        signalThreats: <String, Threat>{'overlay-found': cardSkimmer},
        extraSignals: <IntegritySignal>[
          const IntegritySignal(
              name: 'overlay-found',
              source: 'demo',
              detail: 'fake overlay detector'),
        ],
      );

      final decision = await guard.evaluate();
      expect(decision.name, 'staging-eu');
      expect(decision.blocked, isTrue);
      expect(decision.verdictFor(cardSkimmer).detected, isTrue);
      expect(decision.verdictFor(cardSkimmer).signals.single.source, 'demo');
    });

    test(
        'your own signal names add to the built-in ones instead of replacing them',
        () async {
      final guard = ThreatGuard(
        policy: ThreatPolicy.production(),
        client: FakeGuardClient(
          signals: const <IntegritySignal>[
            IntegritySignal(name: 'su-path', source: 'android')
          ],
        ),
        signalThreats: <String, Threat>{'overlay-found': Threat.debugger},
      );
      final decision = await guard.evaluate();
      expect(decision.verdictFor(Threat.root).detected, isTrue);
      expect(decision.blocked, isTrue);
    });

    test('reportScreenshot pushes a new decision to every watcher', () async {
      final policy = ThreatPolicy.production()
          .restrictFeature('cardDetails', when: <Threat>{Threat.screenshot});
      final guard = ThreatGuard(policy: policy, client: FakeGuardClient());

      final first = <ThreatDecision>[];
      final second = <ThreatDecision>[];
      final one = guard.watch().listen(first.add);
      final two = guard.watch().listen(second.add);
      await waitFor(() => first.isNotEmpty && second.isNotEmpty);

      await guard.reportScreenshot(detail: 'from the demo');
      await waitFor(() => first.length >= 2 && second.length >= 2);

      await one.cancel();
      await two.cancel();

      expect(first.last.verdictFor(Threat.screenshot).detected, isTrue);
      expect(first.last.verdictFor(Threat.screenshot).signals.single.detail,
          'from the demo');
      expect(second.last.allows('cardDetails'), isFalse);
    });

    test('a decision reflects the state when it was asked for', () async {
      final guard = ThreatGuard(
          policy: ThreatPolicy.production(), client: FakeGuardClient());

      // Start a decision, then report a screenshot before it finishes: the
      // decision in flight does not gain the screenshot halfway through.
      final inFlight = guard.evaluate();
      await guard.reportScreenshot(detail: 'arrived mid-check');
      final first = await inFlight;

      expect(first.verdictFor(Threat.screenshot).detected, isFalse);
      expect((await guard.evaluate()).verdictFor(Threat.screenshot).detected,
          isTrue);
    });

    test('reporting a screenshot with nothing watching is harmless', () async {
      final guard = ThreatGuard(
          policy: ThreatPolicy.production(), client: FakeGuardClient());
      await guard.reportScreenshot();
      expect(guard.screenshotSeen, isTrue);
      expect((await guard.evaluate()).verdictFor(Threat.screenshot).detected,
          isTrue);
    });

    test(
        'a screenshot makes the rest of the session restricted until it is cleared',
        () async {
      final client = FakeGuardClient();
      final policy = ThreatPolicy.production()
          .restrictFeature('transfer', when: <Threat>{Threat.screenshot});
      final guard = ThreatGuard(policy: policy, client: client);

      expect((await guard.evaluate()).allows('transfer'), isTrue);

      final decisions = <ThreatDecision>[];
      final subscription = guard.watch().listen(decisions.add);
      await waitFor(() => decisions.isNotEmpty, because: 'the first decision');
      client.controller.add(const ScreenshotEvent(type: 'screenshot'));
      await waitFor(() => decisions.length >= 2,
          because: 'the decision after a screenshot');
      await subscription.cancel();

      expect(decisions.last.verdictFor(Threat.screenshot).detected, isTrue);
      expect(decisions.last.allows('transfer'), isFalse);
      expect(guard.screenshotSeen, isTrue);

      guard.clearScreenshots();
      expect((await guard.evaluate()).allows('transfer'), isTrue);
    });

    test('a screen-recording event is a recording, not a screenshot', () async {
      final client = FakeGuardClient();
      final guard =
          ThreatGuard(policy: ThreatPolicy.production(), client: client);
      final decisions = <ThreatDecision>[];
      final subscription = guard.watch().listen(decisions.add);
      await waitFor(() => decisions.isNotEmpty);
      client.controller.add(const ScreenshotEvent(type: 'screen-recording'));
      await waitFor(() => decisions.length >= 2);
      await subscription.cancel();

      expect(
          decisions.last.verdictFor(Threat.screenRecording).detected, isTrue);
      expect(guard.screenshotSeen, isFalse);
    });
  });
}
