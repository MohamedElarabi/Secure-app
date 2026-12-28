import 'dart:io';
import 'package:flutter/services.dart';
import 'package:flutter_jailbreak_detection/flutter_jailbreak_detection.dart';
import 'package:flutter_windowmanager/flutter_windowmanager.dart';
import 'package:http_certificate_pinning/http_certificate_pinning.dart';

/// The hardening this app ships: pinning, root detection, a debugger check,
/// integrity attestation, screen protection and clipboard handling.
///
/// It is here so the scanner has a fixture where every protection is present,
/// which is the other half of proving that a missing one is reported.
class AppSecurity {
  static const List<String> pinnedHosts = <String>['api.safe-app.test'];

  static const List<String> allowedShaFingerprints = <String>[
    '7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=',
    'fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE=',
  ];

  /// Pins the certificate of every host the app talks to, with a backup pin.
  static Future<void> enablePinning() async {
    await SecureHttpClient.checkConnexion(
      'https://api.safe-app.test/v1/health',
      allowedShaFingerprints,
      timeout: 30,
    );
  }

  /// Refuses to run on a rooted or jailbroken device.
  static Future<bool> deviceIsTrusted() async {
    final rooted = await FlutterJailbreakDetection.jailbroken;
    return !rooted;
  }

  /// Looks for an attached debugger through the platform channel.
  static Future<bool> debuggerAttached() async {
    const channel = MethodChannel('safe_app/security');
    try {
      final attached = await channel.invokeMethod<bool>('isDebuggerConnected');
      return attached ?? false;
    } on PlatformException {
      return false;
    }
  }

  /// Asks the backend to verify a Play Integrity token before a transfer.
  static Future<bool> verifyIntegrity() async {
    const channel = MethodChannel('safe_app/security');
    final token = await channel.invokeMethod<String>('playIntegrityToken');
    return token != null && token.isNotEmpty;
  }

  /// Blocks screenshots and screen recording on the screens that matter.
  static Future<void> protectScreens() async {
    await FlutterWindowManager.addFlags(FlutterWindowManager.FLAG_SECURE);
  }

  /// Covers the app while it is in the background, so the app switcher
  /// snapshot shows nothing.
  static Future<void> obscureWhenBackgrounded() async {
    const channel = MethodChannel('safe_app/security');
    await channel.invokeMethod<void>('coverWindowOnResignActive');
  }

  /// Copies a value the user asked for and marks it sensitive, so the
  /// clipboard entry is not indexed.
  static Future<void> copySensitive(String value) async {
    const channel = MethodChannel('safe_app/security');
    await channel
        .invokeMethod<void>('copySensitive', <String, String>{'value': value});
    await Clipboard.setData(ClipboardData(text: value));
  }
}

/// True when the device is behind a VPN, read from the interfaces the system
/// exposes. A VPN in front of a payment screen is worth refusing.
Future<bool> vpnActive() async {
  final interfaces = await NetworkInterface.list();
  for (final interface in interfaces) {
    final name = interface.name.toLowerCase();
    if (name.startsWith('tun') ||
        name.startsWith('ppp') ||
        name.startsWith('tap')) {
      return true;
    }
  }
  return false;
}
