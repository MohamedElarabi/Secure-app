import 'package:secure_app/guard.dart';

/// The policies this demo runs side by side: production, staging and test over
/// one feature table, and a fourth built from scratch, with an environment name
/// of the app's own and a threat the app declares itself.
///
/// The feature table does not change between environments. What changes is the
/// action, and the action is what decides whether a named feature goes offline.
class DemoSecurityPolicies {
  const DemoSecurityPolicies._();

  /// The app's own feature names. The package never sees these strings: it only
  /// knows that `transfer` is offline while a threat named for it is present.
  // final, not const: a threat compares by id, and a const map or set cannot
  // hold an element whose == is not the compiler's.
  static final Map<String, Set<Threat>> features = <String, Set<Threat>>{
    'transfer': <Threat>{
      Threat.root,
      Threat.hooking,
      Threat.debugger,
      Threat.vpn
    },
    'cardDetails': <Threat>{
      Threat.root,
      Threat.hooking,
      Threat.debugger,
      Threat.vpn,
      Threat.screenshot,
      Threat.screenRecording,
    },
  };

  /// Production: the default table, plus the product decision that a VPN is a
  /// reason to take the money screens offline, not a reason to close the app.
  ///
  /// Root, a hooking framework, a debugger and a tampered app still stop it.
  static ThreatPolicy production() => ThreatPolicy.production(
        overrides: <Threat, ThreatAction>{Threat.vpn: ThreatAction.restrict},
        features: features,
      );

  /// Staging: never stops the session. A rooted or hooked test device keeps the
  /// money screens offline, so a tester sees the restriction production would
  /// apply without losing the app.
  static ThreatPolicy staging() => ThreatPolicy.staging(
        overrides: <Threat, ThreatAction>{
          Threat.root: ThreatAction.restrict,
          Threat.hooking: ThreatAction.restrict,
        },
        features: features,
      );

  /// Test: QA runs on emulators, rooted devices and attached debuggers, so
  /// nothing blocks and nothing goes offline. The two that mean the build is
  /// not the build are warned about, and screen capture is logged.
  static ThreatPolicy test() => ThreatPolicy.test(features: features);

  /// A threat this app declares itself. The package has never heard of it, and
  /// it does not need to: the app maps its own detector's signal name to it.
  static const Threat cardSkimmer =
      Threat('card-skimmer', 'a skimming overlay');

  /// The signal name this app's own detector emits for [cardSkimmer].
  static const String overlaySignal = 'overlay-found';

  /// Nothing from the package's defaults: a name of the app's own, three
  /// actions it chose, and a fallback for every threat it did not name.
  ///
  /// The same feature table as the other three, so the difference on screen is
  /// the policy, not the features.
  static ThreatPolicy stagingEu() => ThreatPolicy.custom(
        name: 'staging-eu',
        actions: <Threat, ThreatAction>{
          Threat.root: ThreatAction.block,
          Threat.vpn: ThreatAction.restrict,
          cardSkimmer: ThreatAction.block,
        },
        fallback: ThreatAction.warn,
        features: features,
      );

  /// Development: everything allowed, so a rooted device, a debugger and an
  /// emulator are expected rather than in the way.
  static ThreatPolicy development() =>
      ThreatPolicy.development(features: features);

  /// A guard for one policy, on the client the demo was given.
  ///
  /// [signals] is what the app's own detectors found; the demo passes the
  /// skimmer signal so the fourth policy has something of its own to decide
  /// about.
  static ThreatGuard guard(
    ThreatPolicy policy,
    GuardClient client, {
    List<IntegritySignal> signals = const <IntegritySignal>[],
  }) =>
      ThreatGuard(
        policy: policy,
        client: client,
        signalThreats: <String, Threat>{overlaySignal: cardSkimmer},
        extraSignals: signals,
      );
}
