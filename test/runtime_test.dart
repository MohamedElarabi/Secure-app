import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;
import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const String package = 'com.example.demo';
const String activity = '.MainActivity';
const String apkPath = '/tmp/secure_app_runtime_test/app-release.apk';

/// A scripted runner that answers by command substring.
ScriptedProcessRunner runnerFor(Map<String, String> answers,
    {List<String>? failing}) {
  final fail = failing ?? const <String>[];
  return ScriptedProcessRunner((command) {
    for (final prefix in fail) {
      if (command.contains(prefix)) {
        return ScriptedProcessRunner.out('', exitCode: 1);
      }
    }
    for (final entry in answers.entries) {
      if (command.contains(entry.key)) {
        return ScriptedProcessRunner.out(entry.value);
      }
    }
    return null;
  });
}

Map<String, String> baseAnswers(
        {String devices =
            'List of devices attached\nemulator-5554\tdevice\n'}) =>
    <String, String>{
      'adb version': 'Android Debug Bridge version 1.0.41',
      'adb devices': devices,
      'getprop ro.kernel.qemu': '1',
      'shell id': 'uid=0(root) gid=0(root)',
      'shell pidof': '4242',
      'am start':
          'Starting: Intent { cmp=com.example.demo/.MainActivity }\nStatus: ok',
      'logcat': '12-26 14:00:00.000  4242  4242 I flutter : app started',
      'jdwp': '4242',
      'adb -s emulator-5554 forward': '',
      'screencap': '',
    };

RuntimeOptions options(
        {bool dryRun = false,
        String? device,
        bool allowDevice = false,
        bool proxyPinning = false,
        String? apk}) =>
    RuntimeOptions(
      projectRoot: '/tmp/secure_app_runtime_test',
      device: device,
      apk: apk ?? apkPath,
      dryRun: dryRun,
      allowDevice: allowDevice,
      proxyPinning: proxyPinning,
      launchTimeout: const Duration(milliseconds: 50),
    );

Directory projectWithManifest() {
  final dir = createProject(<String, String>{
    'android/app/src/main/AndroidManifest.xml': '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="$package">
    <application>
        <activity android:name="$activity" android:exported="true" />
    </application>
</manifest>
''',
  });
  final apk = File(apkPath);
  apk.parent.createSync(recursive: true);
  apk.writeAsBytesSync(<int>[0, 1, 2, 3]);
  return dir;
}

// ---------------------------------------------------------------- png helper

List<int> buildPng(int width, int height, int r, int g, int b) {
  final raw = BytesBuilder();
  for (var y = 0; y < height; y++) {
    raw.addByte(0);
    for (var x = 0; x < width; x++) {
      raw.add(<int>[r, g, b]);
    }
  }
  final idat = ZLibCodec().encode(raw.toBytes());
  final header = ByteData(13)
    ..setUint32(0, width)
    ..setUint32(4, height)
    ..setUint8(8, 8)
    ..setUint8(9, 2);
  final ihdr = header.buffer.asUint8List();
  final out = BytesBuilder()
    ..add(<int>[137, 80, 78, 71, 13, 10, 26, 10])
    ..add(_chunk('IHDR', ihdr))
    ..add(_chunk('IDAT', idat))
    ..add(_chunk('IEND', const <int>[]));
  return out.toBytes();
}

List<int> _chunk(String type, List<int> data) {
  final length = ByteData(4)..setUint32(0, data.length);
  final body = <int>[...ascii.encode(type), ...data];
  final crc = ByteData(4)..setUint32(0, _crc32(body));
  return <int>[
    ...length.buffer.asUint8List(),
    ...body,
    ...crc.buffer.asUint8List()
  ];
}

int _crc32(List<int> bytes) {
  var crc = 0xFFFFFFFF;
  for (final byte in bytes) {
    crc ^= byte;
    for (var bit = 0; bit < 8; bit++) {
      crc = (crc & 1) != 0 ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
    }
  }
  return crc ^ 0xFFFFFFFF;
}

/// A mitmproxy stand-in: no process, no network, canned requests.
class _FakeProxy implements MitmProxy {
  _FakeProxy({this.decrypted = const <String>[], this.starts = true});

  final List<String> decrypted;
  final bool starts;
  bool stopped = false;

  @override
  Future<bool> start(int port) async => starts;

  @override
  Future<List<String>> requests() async => decrypted;

  @override
  Future<void> stop() async {
    stopped = true;
  }
}

void main() {
  group('Device selection', () {
    test('one attached device is used without --device', () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final engine = RuntimeEngine(runner: runnerFor(baseAnswers()));
      final preflight = await engine
          .preflight(RuntimeOptions(projectRoot: dir.path, apk: apkPath));
      expect(preflight.ok, isTrue, reason: preflight.problems.join('; '));
      expect(preflight.selectedSerial, 'emulator-5554');
      expect(preflight.isEmulator, isTrue);
    });

    test('two devices without --device is refused with both serials named',
        () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final runner = runnerFor(baseAnswers(
          devices:
              'List of devices attached\nemulator-5554\tdevice\nR58M12345\tdevice\n'));
      final preflight = await RuntimeEngine(runner: runner)
          .preflight(RuntimeOptions(projectRoot: dir.path, apk: apkPath));
      expect(preflight.ok, isFalse);
      expect(preflight.problems.join(' '), contains('more than one device'));
      expect(preflight.problems.join(' '), contains('R58M12345'));
    });

    test('--device selects one of several', () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final runner = runnerFor(baseAnswers(
          devices:
              'List of devices attached\nemulator-5554\tdevice\nR58M12345\tdevice\n'));
      final preflight = await RuntimeEngine(runner: runner).preflight(
          RuntimeOptions(
              projectRoot: dir.path, apk: apkPath, device: 'R58M12345'));
      expect(preflight.ok, isTrue);
      expect(preflight.selectedSerial, 'R58M12345');
    });

    test('an unknown --device is refused', () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final engine = RuntimeEngine(runner: runnerFor(baseAnswers()));
      final preflight = await engine.preflight(
          RuntimeOptions(projectRoot: dir.path, apk: apkPath, device: 'nope'));
      expect(preflight.ok, isFalse);
      expect(preflight.problems.first, contains('not attached'));
    });

    test('offline devices are not counted as usable', () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final runner = runnerFor(baseAnswers(
          devices: 'List of devices attached\nemulator-5554\toffline\n'));
      final preflight = await RuntimeEngine(runner: runner)
          .preflight(RuntimeOptions(projectRoot: dir.path, apk: apkPath));
      expect(preflight.ok, isFalse);
      expect(preflight.problems.join(' '), contains('no device is attached'));
    });
  });

  group('APK and package discovery', () {
    test('adb parsing skips the header and keeps the state', () {
      final devices = Adb.parseDevices(
          'List of devices attached\nemulator-5554\tdevice\nR58M\toffline\n\n');
      expect(devices, hasLength(2));
      expect(devices.first.isUsable, isTrue);
      expect(devices.last.isUsable, isFalse);
      expect(devices.first.isEmulator, isTrue);
      expect(devices.last.isEmulator, isFalse);
    });

    test('an explicit --apk wins', () {
      final dir = createProject(<String, String>{
        'build/app/outputs/flutter-apk/app-release.apk': 'x'
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final apk =
          ApkResolver.discover(dir.path, explicitPath: '/tmp/elsewhere.apk');
      expect(apk.path, '/tmp/elsewhere.apk');
      expect(apk.source, '--apk');
    });

    test('the newest build output is found', () {
      final dir = createProject(<String, String>{
        'build/app/outputs/flutter-apk/app-release.apk': 'new',
        'build/app/outputs/flutter-apk/app-debug.apk': 'old',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final old =
          File(p.join(dir.path, 'build/app/outputs/flutter-apk/app-debug.apk'));
      old.setLastModifiedSync(DateTime(2020));
      final apk = ApkResolver.discover(dir.path);
      expect(apk.path, endsWith('app-release.apk'));
      expect(apk.exists, isTrue);
    });

    test('a missing APK is reported, not guessed', () {
      final dir = createProject(<String, String>{'lib/main.dart': ''});
      addTearDown(() => dir.deleteSync(recursive: true));
      expect(ApkResolver.discover(dir.path).source, 'missing');
    });

    test('aapt badging output is parsed', () {
      final info = ApkResolver.parseBadging(
        "package: name='com.example.app' versionCode='1'\nlaunchable-activity: name='com.example.app.MainActivity'  label='App'",
      );
      expect(info?.package, 'com.example.app');
      expect(info?.activity, 'com.example.app.MainActivity');
      expect(info?.source, 'aapt');
    });

    test('the project manifest is the fallback', () {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml':
            '<manifest package="com.fallback.app"><application><activity android:name=".Main" /></application></manifest>',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final info = ApkResolver.fromProject(dir.path);
      expect(info.package, 'com.fallback.app');
      expect(info.activity, '.Main');
      expect(info.source, 'project-manifest');
    });

    test('the Gradle applicationId is the last fallback', () {
      final dir = createProject(<String, String>{
        'android/app/build.gradle':
            "android {\n  defaultConfig {\n    applicationId = \"com.gradle.app\"\n  }\n}",
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      expect(ApkResolver.fromProject(dir.path).package, 'com.gradle.app');
    });
  });

  group('Verdicts from synthetic logcat', () {
    Future<CheckResult> runRoot(Map<String, String> answers,
        {List<String>? failing}) async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final engine = RuntimeEngine(
          runner: runnerFor(answers, failing: failing),
          checks: const <RuntimeCheck>[RootReactionCheck()]);
      final report = await engine.run(RuntimeOptions(
          projectRoot: dir.path,
          apk: apkPath,
          launchTimeout: const Duration(milliseconds: 50)));
      return report.results.single;
    }

    test('a detection line in logcat is a reaction', () async {
      final answers = baseAnswers()
        ..['logcat'] =
            '12-26 14:00:00.100 4242 4242 E Security : root detected, refusing to run';
      final result = await runRoot(answers);
      expect(result.verdict, Verdict.reacted);
      expect(result.noteKey, 'rt.note.detectionLogged');
      expect(result.evidence.any((line) => line.contains('root detected')),
          isTrue);
    });

    test('a crash is a reaction', () async {
      final answers = baseAnswers()
        ..['logcat'] =
            '12-26 14:00:00.100 4242 4242 E AndroidRuntime: FATAL EXCEPTION: main';
      final result = await runRoot(answers);
      expect(result.verdict, Verdict.reacted);
      expect(result.noteKey, 'rt.note.crashed');
    });

    test(
        'a process that did not survive is a reaction, without claiming detection',
        () async {
      final answers = baseAnswers()..['shell pidof'] = '';
      final result = await runRoot(answers);
      expect(result.verdict, Verdict.reacted);
      expect(result.noteKey, 'rt.note.exited');
    });

    test(
        'an app that keeps running with no signal is no reaction, and says why that is not proof',
        () async {
      final result = await runRoot(baseAnswers());
      expect(result.verdict, Verdict.noReaction);
      expect(result.noteKey, 'rt.note.noReaction');
      final note = L10n('en')
          .t('rt.note.noReaction', <String, String>{'action': 'root'});
      expect(note, contains('not proof'));
    });

    test('a launch that fails is inconclusive, not a pass', () async {
      final result =
          await runRoot(baseAnswers(), failing: <String>['am start']);
      expect(result.verdict, Verdict.inconclusive);
      expect(result.noteKey, 'rt.note.launchFailed');
    });

    test('an emulator that will not root is inconclusive', () async {
      final answers = baseAnswers()
        ..['shell id'] = 'uid=2000(shell) gid=2000(shell)'
        ..['shell which su'] = '';
      final result = await runRoot(answers, failing: <String>[' root']);
      expect(result.verdict, Verdict.inconclusive);
      expect(result.noteKey, 'rt.note.notRooted');
    });

    test('a physical device never gets rooted', () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final answers =
          baseAnswers(devices: 'List of devices attached\nR58M12345\tdevice\n')
            ..['getprop ro.kernel.qemu'] = '0';
      final engine = RuntimeEngine(
          runner: runnerFor(answers),
          checks: const <RuntimeCheck>[RootReactionCheck()]);
      final report = await RuntimeEngine(
              runner: runnerFor(answers),
              checks: const <RuntimeCheck>[RootReactionCheck()])
          .run(RuntimeOptions(
              projectRoot: dir.path,
              apk: apkPath,
              device: 'R58M12345',
              launchTimeout: const Duration(milliseconds: 50)));
      expect(report.results.single.verdict, Verdict.inconclusive);
      expect(report.results.single.noteKey, 'rt.note.rootPhysical');
      expect(engine, isNotNull);
    });
  });

  group('Debugger and signature refusals', () {
    test('a release build with no JDWP process is inconclusive', () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final answers = baseAnswers()..['jdwp'] = '';
      final report = await RuntimeEngine(
              runner: runnerFor(answers),
              checks: const <RuntimeCheck>[DebuggerReactionCheck()])
          .run(RuntimeOptions(
              projectRoot: dir.path,
              apk: apkPath,
              launchTimeout: const Duration(milliseconds: 50)));
      expect(report.results.single.verdict, Verdict.inconclusive);
      expect(report.results.single.noteKey, 'rt.note.notDebuggable');
    });

    test('resigning is refused on a physical device without --allow-device',
        () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final answers =
          baseAnswers(devices: 'List of devices attached\nR58M12345\tdevice\n')
            ..['getprop ro.kernel.qemu'] = '0';
      final report = await RuntimeEngine(
              runner: runnerFor(answers),
              checks: const <RuntimeCheck>[SignatureChangeCheck()])
          .run(RuntimeOptions(
              projectRoot: dir.path, apk: apkPath, device: 'R58M12345'));
      expect(report.results.single.verdict, Verdict.skipped);
      expect(report.results.single.noteKey, 'rt.note.physicalRefused');
    });

    test('resigning without apksigner is inconclusive and names the tool',
        () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final report = await RuntimeEngine(
        runner: runnerFor(baseAnswers(), failing: <String>['apksigner']),
        checks: const <RuntimeCheck>[SignatureChangeCheck()],
      ).run(RuntimeOptions(projectRoot: dir.path, apk: apkPath));
      expect(report.results.single.verdict, Verdict.inconclusive);
      expect(report.results.single.noteKey, 'rt.note.apksignerMissing');
    });
  });

  group('Screenshot protection', () {
    Future<CheckResult> runWith(List<int> png) async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final runner = ScriptedProcessRunner((command) {
        if (command.contains('screencap')) {
          return ScriptedProcessRunner.out('', bytes: png);
        }
        for (final entry in baseAnswers().entries) {
          if (command.contains(entry.key)) {
            return ScriptedProcessRunner.out(entry.value);
          }
        }
        return null;
      });
      final report = await RuntimeEngine(
              runner: runner, checks: const <RuntimeCheck>[ScreenshotCheck()])
          .run(RuntimeOptions(projectRoot: dir.path, apk: apkPath));
      return report.results.single;
    }

    test('a black frame is a reaction: the screen is blanked', () async {
      final result = await runWith(buildPng(40, 40, 0, 0, 0));
      expect(result.verdict, Verdict.reacted);
      expect(result.noteKey, 'rt.note.frameBlanked');
    });

    test('a frame with content is no reaction', () async {
      final result = await runWith(buildPng(40, 40, 200, 180, 40));
      expect(result.verdict, Verdict.noReaction);
      expect(result.noteKey, 'rt.note.frameCaptured');
    });

    test('a capture that is not a PNG is inconclusive', () async {
      final result = await runWith(utf8.encode('not a png'));
      expect(result.verdict, Verdict.inconclusive);
      expect(result.noteKey, 'rt.note.imageUnreadable');
    });

    test('the PNG probe reads size and brightness', () {
      final stats = PngProbe.analyze(buildPng(32, 16, 255, 255, 255));
      expect(stats?.width, 32);
      expect(stats?.height, 16);
      expect(stats?.isBlank, isFalse);
      expect(PngProbe.analyze(<int>[1, 2, 3]), isNull);
    });
  });

  group('Proxy pinning decides from the traffic', () {
    Directory projectWithCa() {
      final dir = projectWithManifest();
      File('${dir.path}/mitm-ca.pem').writeAsStringSync(
          '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----');
      return dir;
    }

    Map<String, String> proxyAnswers(
            {String logcat =
                '12-26 14:00:00.000 4242 4242 I flutter : app started'}) =>
        baseAnswers()
          ..['logcat'] = logcat
          ..['which mitmproxy'] = '/usr/local/bin/mitmproxy'
          ..['openssl x509 -subject_hash_old'] = 'abcdef01\n'
          ..['shell mkdir -p /data/misc/user/0/cacerts-added'] = ''
          ..['cacerts-added/abcdef01.0'] = ''
          ..['shell remount'] = ''
          ..['system/etc/security/cacerts/abcdef01.0'] = ''
          ..['settings put global http_proxy'] = '';

    Future<(RuntimeReport, ScriptedProcessRunner, _FakeProxy)> runProxy({
      required _FakeProxy proxy,
      Map<String, String>? answers,
      List<String> failing = const <String>[],
      String? caPath,
    }) async {
      final dir = projectWithCa();
      addTearDown(() => dir.deleteSync(recursive: true));
      final runner = runnerFor(answers ?? proxyAnswers(), failing: failing);
      final report = await RuntimeEngine(
        runner: runner,
        checks: <RuntimeCheck>[
          ProxyPinningCheck(
              proxy: proxy, certificatePem: caPath ?? '${dir.path}/mitm-ca.pem')
        ],
      ).run(RuntimeOptions(
        projectRoot: dir.path,
        apk: apkPath,
        proxyPinning: true,
        launchTimeout: const Duration(milliseconds: 50),
      ));
      return (report, runner, proxy);
    }

    test('decrypted traffic means the app accepted the injected certificate',
        () async {
      final proxy = _FakeProxy(decrypted: <String>[
        'GET https://api.demo.test/v1/accounts',
        'POST https://api.demo.test/v1/transfer',
      ]);
      final (report, runner, fake) = await runProxy(proxy: proxy);
      final result = report.results.single;
      expect(result.verdict, Verdict.noReaction);
      expect(result.noteKey, 'rt.note.proxyAccepted');
      expect(result.params['count'], '2');
      expect(result.params['hosts'], contains('api.demo.test'));
      expect(report.exitCode, 1);
      expect(fake.stopped, isTrue);
      expect(
          runner.commands.any((command) => command.contains('http_proxy :0')),
          isTrue);
      expect(
          result.evidence
              .any((line) => line.startsWith('cleanup: remove the system CA')),
          isTrue);
    });

    test('a handshake failure means pinning held', () async {
      final (report, _, _) = await runProxy(
        proxy: _FakeProxy(),
        answers: proxyAnswers(
          logcat:
              '12-26 14:00:00.100 4242 4242 E flutter : SSLHandshakeException: Trust anchor for certification path not found.',
        ),
      );
      expect(report.results.single.verdict, Verdict.reacted);
      expect(report.results.single.noteKey, 'rt.note.tlsRejected');
      expect(report.exitCode, 0);
    });

    test('no traffic is inconclusive, not a pass', () async {
      final (report, _, _) = await runProxy(proxy: _FakeProxy());
      expect(report.results.single.verdict, Verdict.inconclusive);
      expect(report.results.single.noteKey, 'rt.note.proxyNoTraffic');
    });

    test('a failed remount falls back to the user certificate and says so',
        () async {
      final proxy =
          _FakeProxy(decrypted: <String>['GET https://api.demo.test/v1/me']);
      final (report, _, _) = await runProxy(
        proxy: proxy,
        answers: proxyAnswers(),
        failing: <String>[' remount'],
      );
      final evidence = report.results.single.evidence.join('\n');
      expect(evidence, contains('only the user certificate'));
      expect(report.results.single.verdict, Verdict.noReaction);
    });

    test('cleanup runs even when the proxy never starts', () async {
      final (report, runner, fake) =
          await runProxy(proxy: _FakeProxy(starts: false));
      final result = report.results.single;
      expect(result.verdict, Verdict.inconclusive);
      expect(result.noteKey, 'rt.note.proxyStartFailed');
      expect(
          result.evidence
              .any((line) => line.startsWith('cleanup: clear the proxy')),
          isTrue);
      expect(fake.stopped, isFalse,
          reason: 'nothing to stop when it never started');
      expect(
          runner.commands.any((command) => command.contains('http_proxy :0')),
          isTrue);
    });
  });

  group('Proxy pinning is opt-in', () {
    test('it is skipped when --proxy-pinning was not passed', () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final report = await RuntimeEngine(
              runner: runnerFor(baseAnswers()),
              checks: <RuntimeCheck>[ProxyPinningCheck(proxy: _FakeProxy())])
          .run(RuntimeOptions(projectRoot: dir.path, apk: apkPath));
      expect(report.results.single.verdict, Verdict.skipped);
      expect(report.results.single.noteKey, 'rt.note.optIn');
    });

    test('it is skipped, not failed, when mitmproxy is not installed',
        () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final report = await RuntimeEngine(
        runner: runnerFor(baseAnswers(), failing: <String>['which mitmproxy']),
        checks: <RuntimeCheck>[ProxyPinningCheck(proxy: _FakeProxy())],
      ).run(RuntimeOptions(
          projectRoot: dir.path, apk: apkPath, proxyPinning: true));
      expect(report.results.single.verdict, Verdict.skipped);
      expect(report.results.single.noteKey, 'rt.note.noMitmproxy');
      expect(report.exitCode, 0);
    });

    test(
        'a TLS failure under the proxy is a reaction, and the proxy is cleared',
        () async {
      final dir = projectWithManifest();
      addTearDown(() => dir.deleteSync(recursive: true));
      final answers = baseAnswers()
        ..['which mitmproxy'] = '/usr/local/bin/mitmproxy'
        ..['logcat'] =
            '12-26 14:00:00.100 4242 4242 E flutter : javax.net.ssl.SSLHandshakeException: Trust anchor for certification path not found.';
      final runner = runnerFor(answers);
      final report = await RuntimeEngine(
              runner: runner,
              checks: <RuntimeCheck>[ProxyPinningCheck(proxy: _FakeProxy())])
          .run(RuntimeOptions(
              projectRoot: dir.path,
              apk: apkPath,
              proxyPinning: true,
              launchTimeout: const Duration(milliseconds: 50)));
      expect(report.results.single.verdict, Verdict.reacted);
      expect(report.results.single.noteKey, 'rt.note.tlsRejected');
      expect(
          runner.commands.any((command) => command.contains('http_proxy :0')),
          isTrue);
    });
  });

  group('Dry run and CLI', () {
    test('a dry run executes nothing and still prints a plan', () async {
      final runner = RecordingProcessRunner();
      final report = await RuntimeEngine(runner: runner).run(RuntimeOptions(
        projectRoot: 'test/fixtures/unprotected_flutter_app',
        dryRun: true,
      ));
      expect(report.commands, isNotEmpty,
          reason: 'the plan is the recorded command list');
      expect(
          report.commands.every((command) =>
              command.startsWith('adb') ||
              command.startsWith('keytool') ||
              command.startsWith('apksigner') ||
              command.startsWith('which')),
          isTrue);
      expect(report.dryRun, isTrue);
      expect(report.preflight.ok, isTrue,
          reason: 'a dry run must not fail preflight');
      expect(report.results, isNotEmpty);
    });

    test('the CLI prints the plan and exits 0 without a device', () async {
      final out = StringBuffer();
      final err = StringBuffer();
      final code =
          await SecureAppCli(output: out, errorOutput: err, colorEnabled: false)
              .run(<String>[
        'runtime',
        'test/fixtures/unprotected_flutter_app',
        '--dry-run'
      ]);
      expect(code, 0);
      expect(out.toString(), contains('Command plan'));
      expect(out.toString(), contains('com.example.unprotected_app'));
    });

    test('the CLI refuses --check together with --dry-run', () async {
      final err = StringBuffer();
      final code = await SecureAppCli(
              output: StringBuffer(), errorOutput: err, colorEnabled: false)
          .run(<String>['runtime', '.', '--check', '--dry-run']);
      expect(code, 2);
    });

    test('a missing directory is a usage error', () async {
      final code = await SecureAppCli(
              output: StringBuffer(),
              errorOutput: StringBuffer(),
              colorEnabled: false)
          .run(<String>['runtime', '/definitely/not/here']);
      expect(code, 2);
    });
  });
}
