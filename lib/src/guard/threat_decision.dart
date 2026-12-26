/// The policy applied to what was detected: what the app should do, and which
/// of its own features are offline.
library;

import 'guard_client.dart';
import 'threat_policy.dart';
import 'threat_report.dart';

/// One threat, what the policy says about it, and what said it was there.
class ThreatVerdict {
  const ThreatVerdict({
    required this.threat,
    required this.action,
    required this.detected,
    this.signals = const <IntegritySignal>[],
  });

  final Threat threat;
  final ThreatAction action;
  final bool detected;
  final List<IntegritySignal> signals;

  /// One line: the threat, the action, and the signals that fired.
  String get reason {
    if (!detected) {
      return '${threat.id}: not detected (${action.name})';
    }
    final names = signals.map((signal) => signal.name).join(', ');
    return '${threat.id}: ${action.name} ($names)';
  }

  Map<String, Object?> toJson() => <String, Object?>{
        'threat': threat.id,
        'action': action.name,
        'detected': detected,
        if (signals.isNotEmpty)
          'signals': signals.map((signal) => signal.toJson()).toList(),
      };
}

/// What the app should do now, given a [ThreatPolicy] and a [ThreatReport].
///
/// Every threat has a verdict, detected or not, so a log or a support ticket
/// can show the whole table instead of only the thing that fired.
class ThreatDecision {
  const ThreatDecision({
    required this.name,
    required this.environment,
    required this.fallback,
    required this.verdicts,
    required this.restrictedFeatures,
    this.featureAvailability = const <String, bool>{},
    this.unchecked = const <String>[],
  });

  /// Applies [policy] to [report].
  factory ThreatDecision.of({
    required ThreatPolicy policy,
    required ThreatReport report,
  }) {
    // The built-in threats, then any threat the policy names or the report
    // carries. A threat this package has never heard of still gets a verdict:
    // it is not dropped for being unknown.
    final threats = <Threat>{
      ...Threat.values,
      ...policy.actions.keys,
      for (final set in policy.features.values) ...set,
      ...report.threats,
    };
    final verdicts = <ThreatVerdict>[
      for (final threat in threats)
        ThreatVerdict(
          threat: threat,
          action: policy.actionFor(threat),
          detected: report.fired(threat),
          signals: report.signalsFor(threat),
        ),
    ];

    final restricted = <String>{};
    for (final entry in policy.features.entries) {
      for (final verdict in verdicts) {
        if (!entry.value.contains(verdict.threat) || !verdict.detected) {
          continue;
        }
        if (verdict.action == ThreatAction.restrict ||
            verdict.action == ThreatAction.block) {
          restricted.add(entry.key);
          break;
        }
      }
    }

    return ThreatDecision(
      name: policy.name,
      environment: policy.environment,
      fallback: policy.fallback,
      verdicts: List<ThreatVerdict>.unmodifiable(verdicts),
      restrictedFeatures: List<String>.unmodifiable(
        restricted.toList()..sort(),
      ),
      featureAvailability: <String, bool>{
        for (final name in policy.featureNames)
          name: !restricted.contains(name),
      },
      unchecked: report.unchecked,
    );
  }

  /// What the policy called itself: an environment name, or a custom one.
  final String name;

  /// The built-in environment, or null for a custom policy.
  final GuardEnvironment? environment;

  /// What the policy does about a threat it does not name, and what
  /// [verdictFor] answers for a threat this decision never saw.
  final ThreatAction fallback;

  /// Every threat, in [Threat] order.
  final List<ThreatVerdict> verdicts;

  /// The app features that are offline right now, sorted.
  final List<String> restrictedFeatures;

  /// Every feature the policy names, and whether it is available now.
  ///
  /// A feature that is missing here was never named in the policy, and is
  /// always available.
  final Map<String, bool> featureAvailability;

  /// Checks that could not answer. A decision with entries here is not a clean
  /// decision: something was not looked at.
  final List<String> unchecked;

  /// The threats that fired, with their verdicts.
  List<ThreatVerdict> get detected =>
      verdicts.where((verdict) => verdict.detected).toList();

  /// True when a detected threat's action is [ThreatAction.block].
  bool get blocked =>
      detected.any((verdict) => verdict.action == ThreatAction.block);

  /// True when a detected threat's action is [ThreatAction.warn].
  bool get warned =>
      detected.any((verdict) => verdict.action == ThreatAction.warn);

  /// True when a detected threat's action is [ThreatAction.restrict].
  ///
  /// A policy can restrict without naming features; this still says so, so an
  /// app can fall back to a safe mode it did not enumerate.
  bool get restricted =>
      detected.any((verdict) => verdict.action == ThreatAction.restrict);

  /// The verdict for [threat].
  ///
  /// A threat this decision never saw gets the policy's [fallback] and is not
  /// detected, which is the same answer the policy would give for a threat it
  /// does not name.
  ThreatVerdict verdictFor(Threat threat) {
    for (final verdict in verdicts) {
      if (verdict.threat == threat) {
        return verdict;
      }
    }
    return ThreatVerdict(
      threat: threat,
      action: fallback,
      detected: false,
    );
  }

  /// False while [feature] is offline.
  ///
  /// A feature goes offline when a threat named for it is detected and that
  /// threat's action is [ThreatAction.restrict] or [ThreatAction.block]. A
  /// feature the policy never mentions is always available.
  bool allows(String feature) => !restrictedFeatures.contains(feature);

  /// One line for a log or a screen.
  String get summary {
    final fired = detected;
    if (fired.isEmpty) {
      final tail = unchecked.isEmpty
          ? ''
          : ' (${unchecked.length} check(s) could not answer)';
      return '$name: nothing detected$tail';
    }
    final parts = fired
        .map((verdict) => '${verdict.threat.id} ${verdict.action.name}')
        .join(', ');
    final offline = restrictedFeatures.isEmpty
        ? ''
        : '; offline: ${restrictedFeatures.join(', ')}';
    return '$name: $parts$offline';
  }

  Map<String, Object?> toJson() => <String, Object?>{
        'name': name,
        'blocked': blocked,
        'warned': warned,
        'restricted': restricted,
        'features': featureAvailability,
        'verdicts': verdicts.map((verdict) => verdict.toJson()).toList(),
        if (unchecked.isNotEmpty) 'unchecked': unchecked,
      };
}
