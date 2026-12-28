import 'dart:io';

import 'guard_client.dart';

/// Finds signals without the platform channel, using only what Dart can see.
///
/// These are weak on purpose: a rooted device can hide a file from an app, and
/// Dart cannot query the package manager. The native side is the authority, and
/// [DeviceIntegrityResult.sources] says which side answered.
class DartIntegrityProbe {
  const DartIntegrityProbe({this.pathExists, this.operatingSystem});

  /// Injectable for tests: the real probe checks the filesystem.
  final bool Function(String path)? pathExists;

  /// Injectable for tests: the real probe asks [Platform.operatingSystem].
  final String? operatingSystem;

  static const List<String> androidRootPaths = <String>[
    '/system/app/Superuser.apk',
    '/system/app/SuperSU.apk',
    '/system/xbin/su',
    '/system/bin/su',
    '/sbin/su',
    '/sbin/.magisk',
    '/data/adb/magisk',
    '/data/local/xbin/su',
    '/data/local/bin/su',
    '/su/bin/su',
  ];

  static const List<String> iosJailbreakPaths = <String>[
    '/Applications/Cydia.app',
    '/Applications/Sileo.app',
    '/Library/MobileSubstrate/MobileSubstrate.dylib',
    '/bin/bash',
    '/usr/sbin/sshd',
    '/etc/apt',
    '/private/var/lib/cydia',
    '/usr/lib/libjailbreak.dylib',
  ];

  bool _exists(String path) => (pathExists ?? _realExists)(path);

  static bool _realExists(String path) {
    try {
      return File(path).existsSync() || Directory(path).existsSync();
    } on FileSystemException {
      return false;
    }
  }

  /// Signals for the platform this code is running on.
  List<IntegritySignal> probe() {
    final operatingSystem = this.operatingSystem ?? Platform.operatingSystem;
    if (operatingSystem == 'android') {
      return <IntegritySignal>[
        for (final path in androidRootPaths)
          if (_exists(path))
            IntegritySignal(name: 'su-path', source: 'dart', detail: path),
      ];
    }
    if (operatingSystem == 'ios') {
      return <IntegritySignal>[
        for (final path in iosJailbreakPaths)
          if (_exists(path))
            IntegritySignal(
                name: 'jailbreak-path', source: 'dart', detail: path),
      ];
    }
    return const <IntegritySignal>[];
  }
}

/// Root, jailbreak and compromise checks, from Dart and from the plugin.
///
/// Every method returns a [DeviceIntegrityResult] with the signals that fired,
/// never a bare bool: "compromised" without the evidence is not something a
/// security decision should rest on.
class DeviceIntegrity {
  DeviceIntegrity({this.client, DartIntegrityProbe? probe})
      : probe = probe ?? const DartIntegrityProbe();

  /// Null when the caller only wants the Dart heuristics.
  final GuardClient? client;
  final DartIntegrityProbe probe;

  Future<DeviceIntegrityResult> isRooted() =>
      _check(<String>{'android', 'dart'}, platform: 'android');

  Future<DeviceIntegrityResult> isJailbroken() =>
      _check(<String>{'ios', 'dart'}, platform: 'ios');

  /// True when the device is behind a VPN.
  ///
  /// Dart sees the interfaces the process can list; the platform can say
  /// whether the active network is a VPN transport. When the platform cannot
  /// answer, the result says so in [DeviceIntegrityResult.unavailable] instead
  /// of reporting a clean "no VPN".
  Future<DeviceIntegrityResult> isVpnActive() async {
    final signals = <IntegritySignal>[];
    final sources = <String>[];
    final unavailable = <String>[];

    try {
      final interfaces = await NetworkInterface.list(
          includeLoopback: false, includeLinkLocal: true);
      sources.add('dart');
      for (final interface in interfaces) {
        final name = interface.name.toLowerCase();
        if (name.startsWith('tun') ||
            name.startsWith('ppp') ||
            name.startsWith('tap') ||
            name.startsWith('utun')) {
          signals.add(IntegritySignal(
              name: 'vpn-interface', source: 'dart', detail: interface.name));
        }
      }
    } on SocketException catch (error) {
      unavailable
          .add('dart: the interfaces could not be listed (${error.message})');
    } on Object catch (error) {
      unavailable.add('dart: $error');
    }

    final guard = client;
    if (guard != null) {
      try {
        if (await guard.available) {
          final native = await guard.nativeVpnActive();
          if (native == null) {
            unavailable.add('native: the platform could not answer');
          } else {
            sources.add('native');
            if (native) {
              signals.add(
                  IntegritySignal(name: 'vpn-transport', source: 'native'));
            }
          }
        } else {
          unavailable.add('native: the plugin is not registered in this app');
        }
      } on GuardUnavailable catch (error) {
        unavailable.add('native: ${error.message}');
      } on Object catch (error) {
        unavailable.add('native: $error');
      }
    }

    return DeviceIntegrityResult(
      compromised: signals.isNotEmpty,
      signals: signals,
      sources: sources,
      unavailable: unavailable,
    );
  }

  /// Everything, from every source that answers.
  Future<DeviceIntegrityResult> isCompromised() =>
      _check(<String>{'android', 'ios', 'dart'});

  Future<DeviceIntegrityResult> _check(Set<String> wantedSources,
      {String? platform}) async {
    final signals = <IntegritySignal>[];
    final sources = <String>[];
    final unavailable = <String>[];

    final dartSignals = probe.probe();
    if (dartSignals.isNotEmpty) {
      sources.add('dart');
      signals.addAll(dartSignals);
    } else {
      sources.add('dart');
    }

    final guard = client;
    if (guard != null) {
      try {
        if (await guard.available) {
          final nativeSignals = await guard.nativeIntegritySignals();
          if (nativeSignals.isNotEmpty) {
            sources.add('native');
            signals.addAll(nativeSignals
                .where((signal) => wantedSources.contains(signal.source)));
          } else {
            sources.add('native');
          }
        } else {
          unavailable.add('native: the plugin is not registered in this app');
        }
      } on GuardUnavailable catch (error) {
        unavailable.add('native: ${error.message}');
      } on Object catch (error) {
        unavailable.add('native: $error');
      }
    } else {
      unavailable.add('native: no client was configured');
    }

    if (platform != null) {
      final offPlatform = signals.where(
          (signal) => signal.source != platform && signal.source != 'dart');
      signals.removeWhere((signal) => offPlatform.contains(signal));
    }

    final compromising = signals.where((signal) =>
        !DeviceIntegrityResult.informationalSignals.contains(signal.name));

    return DeviceIntegrityResult(
      compromised: compromising.isNotEmpty,
      signals: List<IntegritySignal>.unmodifiable(signals),
      sources: List<String>.unmodifiable(sources),
      unavailable: List<String>.unmodifiable(unavailable),
    );
  }
}
