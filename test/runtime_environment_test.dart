import 'dart:io';

import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

void main() {
  test('a tun interface means a VPN is active', () {
    final environment = RuntimeEnvironment.parse(
      ipLink: '1: lo: <LOOPBACK,UP> mtu 65536\n'
          '2: tun0: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1500\n'
          '3: wlan0: <BROADCAST,MULTICAST,UP> mtu 1500\n',
      dumpsys: '',
    );
    expect(environment.vpnActive, isTrue);
    expect(environment.signals.single, contains('tun0'));
  });

  test('the VPN transport in dumpsys is enough on its own', () {
    final environment = RuntimeEnvironment.parse(
      ipLink: '1: lo: <LOOPBACK,UP> mtu 65536\n',
      dumpsys:
          'Active default network: 100\n  NetworkAgentInfo{ ni{...}  lp{...} } '
          'nc{[ Transports: WIFI VPN Capabilities: INTERNET ]}',
    );
    expect(environment.vpnActive, isTrue);
    expect(environment.signals.single, contains('dumpsys'));
  });

  test('no tunnel and a reachable device means no VPN', () {
    final environment = RuntimeEnvironment.parse(
      ipLink:
          '1: lo: <LOOPBACK,UP> mtu 65536\n2: wlan0: <BROADCAST,UP> mtu 1500\n',
      dumpsys: 'Active default network: 100',
    );
    expect(environment.vpnActive, isFalse);
    expect(environment.vpnLabel, 'not detected');
  });

  test('an empty device answer is unknown, not a clean no', () {
    final environment = RuntimeEnvironment.parse(ipLink: '', dumpsys: '');
    expect(environment.vpnActive, isNull);
    expect(environment.unavailable, isNotEmpty);
    expect(environment.vpnLabel, 'unknown');
  });

  test('a run reports the environment and never turns it into a finding',
      () async {
    final dir = Directory.systemTemp.createTempSync('rt_env_');
    addTearDown(() => dir.deleteSync(recursive: true));
    Directory('${dir.path}/android/app/src/main').createSync(recursive: true);
    File('${dir.path}/android/app/src/main/AndroidManifest.xml')
        .writeAsStringSync(
      '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">'
      '<application><activity android:name=".MainActivity" android:exported="true" /></application></manifest>',
    );
    final apk = File('/tmp/secure_app_env_test/app-release.apk');
    apk.parent.createSync(recursive: true);
    apk.writeAsBytesSync(<int>[0, 1, 2, 3]);
    final runner = ScriptedProcessRunner((command) {
      if (command.contains('ip link show')) {
        return ScriptedProcessRunner.out('2: tun0: <POINTOPOINT,UP> mtu 1500');
      }
      if (command.contains('dumpsys connectivity')) {
        return ScriptedProcessRunner.out('Active default network: 100');
      }
      if (command.contains('adb devices')) {
        return ScriptedProcessRunner.out(
            'List of devices attached\nemulator-5554\tdevice\n');
      }
      if (command.contains('adb version')) {
        return ScriptedProcessRunner.out('Android Debug Bridge version 1.0.41');
      }
      if (command.contains('ro.kernel.qemu')) {
        return ScriptedProcessRunner.out('1');
      }
      return null;
    });
    final report =
        await RuntimeEngine(runner: runner, checks: const <RuntimeCheck>[]).run(
            RuntimeOptions(
                projectRoot: dir.path,
                apk: apk.path,
                launchTimeout: const Duration(milliseconds: 30)));
    expect(report.environment?.vpnActive, isTrue);
    expect(report.exitCode, 0);
    expect(report.results, isEmpty);
  });
}
