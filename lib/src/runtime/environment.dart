/// Facts about the device the run happened on.
///
/// These are not verdicts about the app: a VPN being up is an environment
/// fact, and it never counts as a finding against the app.
class RuntimeEnvironment {
  const RuntimeEnvironment({
    this.vpnActive,
    this.signals = const <String>[],
    this.unavailable = const <String>[],
  });

  /// True when a tunnel was found, false when the device answered and had none,
  /// null when it could not be determined.
  final bool? vpnActive;

  /// What produced the answer, e.g. `tun0 in ip link show`.
  final List<String> signals;

  /// Why the answer is unknown, when it is.
  final List<String> unavailable;

  String get vpnLabel => switch (vpnActive) {
        true => 'active',
        false => 'not detected',
        null => 'unknown',
      };

  static const List<String> tunnelPrefixes = <String>[
    'tun',
    'ppp',
    'tap',
    'utun',
    'wg'
  ];

  /// Reads the two places Android reports a VPN: the link list and the
  /// connectivity dump.
  static RuntimeEnvironment parse(
      {required String ipLink, required String dumpsys}) {
    final signals = <String>[];
    final unavailable = <String>[];
    var active = false;

    for (final line in ipLink.split('\n')) {
      final trimmed = line.trim();
      if (trimmed.isEmpty) continue;
      // `2: tun0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1500 ...`
      final match = RegExp(r'^\d+:\s+([A-Za-z0-9_.@-]+):').firstMatch(trimmed);
      if (match == null) continue;
      final name = match.group(1)!.split('@').first.toLowerCase();
      if (!tunnelPrefixes.any(name.startsWith)) continue;
      active = true;
      signals.add('$name in ip link show');
    }

    for (final line in dumpsys.split('\n')) {
      final lower = line.toLowerCase();
      if (!lower.contains('vpn')) continue;
      final marked = lower.contains('transport_vpn') ||
          lower.contains('transport: vpn') ||
          lower.contains('vpn=true') ||
          (lower.contains('transport') && RegExp(r'\bvpn\b').hasMatch(lower)) ||
          (lower.contains('capabilities') &&
              RegExp(r'\bvpn\b').hasMatch(lower));
      if (!marked) continue;
      active = true;
      signals.add('VPN transport in dumpsys connectivity');
      break;
    }

    if (signals.isEmpty) {
      if (ipLink.trim().isEmpty && dumpsys.trim().isEmpty) {
        unavailable.add('the device returned no network state');
        return RuntimeEnvironment(vpnActive: null, unavailable: unavailable);
      }
      return const RuntimeEnvironment(vpnActive: false);
    }
    return RuntimeEnvironment(vpnActive: active, signals: signals);
  }
}
