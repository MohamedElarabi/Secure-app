import 'dart:io';

import 'package:test/test.dart';

/// The plugin's own Android manifest is the only place a permission can be
/// declared for every app that uses the package. A missing one is not a build
/// error: the call throws SecurityException at run time, on a device, which is
/// exactly how ACCESS_NETWORK_STATE went missing once.
void main() {
  final manifest = File('android/src/main/AndroidManifest.xml');

  test('the plugin manifest exists', () {
    expect(manifest.existsSync(), isTrue,
        reason:
            'android/src/main/AndroidManifest.xml declares the permissions the plugin needs');
  });

  test('ACCESS_NETWORK_STATE is declared for VPN detection', () {
    final text = manifest.readAsStringSync();
    expect(text, contains('android.permission.ACCESS_NETWORK_STATE'));
  });

  test('the root manager packages are visible on Android 11 and later', () {
    final text = manifest.readAsStringSync();
    expect(text, contains('<queries>'));
    for (final package in <String>[
      'com.topjohnwu.magisk',
      'com.noshufou.android.su',
      'eu.chainfire.supersu',
    ]) {
      expect(text, contains(package),
          reason: '$package must be named in <queries>');
    }
  });

  test('nothing in the plugin asks for a permission it does not need', () {
    final text = manifest.readAsStringSync();
    final declared = RegExp(r'<uses-permission[^>]*android:name="([^"]+)"')
        .allMatches(text)
        .map((match) => match.group(1))
        .toList();
    expect(declared, <String>['android.permission.ACCESS_NETWORK_STATE']);
  });
}
