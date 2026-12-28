/// What was detected, before any policy is applied.
///
/// A signal is a name and a source, which is what the plugin and the Dart
/// probes already produce. This turns those names into threats, and keeps the
/// signals so a decision can say why it fired.
library;

import 'guard_client.dart';
import 'threat_policy.dart';

/// Signal name to threat, for the names this package and its plugin emit.
///
/// A name that is not here is not dropped: it is filed under
/// [Threat.integrity] and listed in [ThreatReport.unmappedNames], so a custom
/// detector still reaches the policy and still shows up in the decision. Pass
/// your own names to [ThreatReport] or [ThreatGuard] to add to this map or to
/// change what a name means; the built-in names stay unless you override them.
const Map<String, Threat> defaultSignalThreats = <String, Threat>{
  // root and jailbreak
  'su-path': Threat.root,
  'root-manager-package': Threat.root,
  'magisk-package': Threat.root,
  'test-keys': Threat.root,
  'jailbreak-path': Threat.root,
  'jailbreak-url-scheme': Threat.root,
  'cydia-url-scheme': Threat.root,
  'sandbox-escape': Threat.root,
  // emulator
  'emulator-fingerprint': Threat.emulator,
  'emulator-property': Threat.emulator,
  // developer options: a finding, not a compromise
  'usb-debugging': Threat.developer,
  'developer-options': Threat.developer,
  // hooking
  'frida-module': Threat.hooking,
  'frida-port': Threat.hooking,
  'frida-server': Threat.hooking,
  'hook-detected': Threat.hooking,
  // debugger
  'debugger-attached': Threat.debugger,
  'debugger-waiting': Threat.debugger,
  // vpn
  'vpn-interface': Threat.vpn,
  'vpn-transport': Threat.vpn,
  // tampering
  'signature-mismatch': Threat.integrity,
  'integrity-mismatch': Threat.integrity,
  'repackaged': Threat.integrity,
  // screen
  'screenshot-taken': Threat.screenshot,
  'screen-captured': Threat.screenRecording,
};

/// The signals that fired, grouped by the threat they belong to, plus the
/// checks that could not answer.
///
/// Mutable on purpose: a guard collects into it from several sources and then
/// hands it to a policy.
class ThreatReport {
  ThreatReport({Map<String, Threat>? signalThreats})
      : signalThreats = <String, Threat>{
          ...defaultSignalThreats,
          ...?signalThreats,
        };

  /// The signals of one [DeviceIntegrityResult], plus the sources that could
  /// not answer.
  factory ThreatReport.fromIntegrity(
    DeviceIntegrityResult result, {
    Map<String, Threat>? signalThreats,
  }) {
    final report = ThreatReport(signalThreats: signalThreats);
    report.addAll(result.signals);
    report.addUnchecked(result.unavailable);
    return report;
  }

  final Map<String, Threat> signalThreats;

  final Map<Threat, List<IntegritySignal>> _signals =
      <Threat, List<IntegritySignal>>{};
  final List<String> _unchecked = <String>[];
  final Set<String> _unmapped = <String>{};

  /// Records one signal, under the threat its name maps to.
  void add(IntegritySignal signal) {
    final mapped = signalThreats[signal.name];
    if (mapped == null) {
      _unmapped.add(signal.name);
    }
    (_signals[mapped ?? Threat.integrity] ??= <IntegritySignal>[]).add(signal);
  }

  void addAll(Iterable<IntegritySignal> signals) {
    for (final signal in signals) {
      add(signal);
    }
  }

  /// Records a threat that has no signal object of its own, such as a
  /// screenshot that has already been taken.
  void mark(Threat threat, {String detail = '', String source = 'app'}) {
    (_signals[threat] ??= <IntegritySignal>[]).add(
      IntegritySignal(name: threat.id, source: source, detail: detail),
    );
  }

  /// A check that could not answer, and why. Never a clean result.
  void addUnchecked(Iterable<String> lines) => _unchecked.addAll(lines);

  /// True when at least one signal for [threat] fired.
  bool fired(Threat threat) =>
      (_signals[threat] ?? const <IntegritySignal>[]).isNotEmpty;

  List<IntegritySignal> signalsFor(Threat threat) =>
      List<IntegritySignal>.unmodifiable(
        _signals[threat] ?? const <IntegritySignal>[],
      );

  /// Every threat that fired, with its signals.
  Map<Threat, List<IntegritySignal>> get all => <Threat, List<IntegritySignal>>{
        for (final entry in _signals.entries)
          if (entry.value.isNotEmpty)
            entry.key: List<IntegritySignal>.unmodifiable(entry.value),
      };

  Set<Threat> get threats =>
      _signals.keys.where((threat) => _signals[threat]!.isNotEmpty).toSet();

  /// The checks that could not answer.
  List<String> get unchecked => List<String>.unmodifiable(_unchecked);

  /// Signal names this report had no mapping for. They were filed under
  /// [Threat.integrity].
  Set<String> get unmappedNames => Set<String>.unmodifiable(_unmapped);

  /// Adds everything in [other] to this report.
  ThreatReport merge(ThreatReport other) {
    for (final entry in other._signals.entries) {
      (_signals[entry.key] ??= <IntegritySignal>[]).addAll(entry.value);
    }
    _unchecked.addAll(other._unchecked);
    _unmapped.addAll(other._unmapped);
    return this;
  }

  Map<String, Object?> toJson() => <String, Object?>{
        'threats': <String, List<Map<String, Object?>>>{
          for (final entry in all.entries)
            entry.key.id: entry.value.map((signal) => signal.toJson()).toList(),
        },
        if (_unmapped.isNotEmpty) 'unmapped': _unmapped.toList()..sort(),
        if (_unchecked.isNotEmpty) 'unchecked': _unchecked,
      };
}
