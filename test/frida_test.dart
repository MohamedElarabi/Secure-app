import 'dart:io';

import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const String package = 'com.example.demo';
const String apkPath = '/tmp/secure_app_frida_test/app-release.apk';

ScriptedProcessRunner runnerFor(
  Map<String, String> answers, {
  List<String> failing = const <String>[],
}) {
  return ScriptedProcessRunner((command) {
    for (final prefix in failing) {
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

Directory project() {
  final dir = createProject(<String, String>{
    'android/app/src/main/AndroidManifest.xml': '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="$package">
    <application>
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
''',
  });
  final apk = File(apkPath);
  apk.parent.createSync(recursive: true);
  apk.writeAsBytesSync(<int>[0, 1, 2, 3]);
  return dir;
}

Map<String, String> baseAnswers({
  String abi = 'arm64-v8a',
  String logcat = '12-26 14:00:00.000  4242  4242 I flutter : app started',
  String devices = 'List of devices attached\nemulator-5554\tdevice\n',
}) =>
    <String, String>{
      'adb version': 'Android Debug Bridge version 1.0.41',
      'adb devices': devices,
      'getprop ro.kernel.qemu': '1',
      'getprop ro.product.cpu.abi': abi,
      'shell id': 'uid=0(root) gid=0(root)',
      'shell pidof': '4242',
      'shell pkill': '',
      'shell rm -f': '',
      'shell chmod': '',
      'nohup': '',
      'cat /proc/net/tcp': '  0: 00000000:69A2 00000000:0000 0A',
      'am start':
          'Starting: Intent { cmp=com.example.demo/.MainActivity }\nStatus: ok',
      'am force-stop': '',
      'logcat': logcat,
      'adb -s emulator-5554 forward': '',
      'which frida-server': '/usr/local/bin/frida-server',
      'which frida': '/usr/local/bin/frida',
      'frida -U': '',
    };

Future<RuntimeReport> runFrida(
  ScriptedProcessRunner runner, {
  bool frida = true,
  String? serverPath,
  String? device,
  bool allowDevice = false,
  bool download = false,
  FridaFetcher? fetcher,
  String? cacheDir,
}) async {
  final dir = project();
  addTearDown(() => dir.deleteSync(recursive: true));
  final engine = RuntimeEngine(
      runner: runner, checks: const <RuntimeCheck>[FridaReactionCheck()]);
  return engine.run(RuntimeOptions(
    projectRoot: dir.path,
    apk: apkPath,
    device: device,
    allowDevice: allowDevice,
    frida: frida,
    fridaServerPath: serverPath,
    fridaDownload: download,
    fridaFetcher: fetcher,
    fridaCacheDir: cacheDir,
    launchTimeout: const Duration(milliseconds: 60),
  ));
}

class _NoNetworkFetcher implements FridaFetcher {
  int calls = 0;

  @override
  Future<FridaAsset> get(Uri uri) async {
    calls++;
    return const FridaAsset(
        statusCode: 500, error: 'the test must not download');
  }
}

void main() {
  test('without --frida the check is skipped, not omitted', () async {
    final report = await runFrida(runnerFor(baseAnswers()), frida: false);
    expect(report.results, hasLength(1));
    final result = report.results.single;
    expect(result.verdict, Verdict.skipped);
    expect(result.evidence.single, contains('--frida'));
  });

  test('a missing frida-server is skipped with the exact instruction',
      () async {
    final report = await runFrida(
      runnerFor(baseAnswers(), failing: <String>['which frida-server']),
    );
    final result = report.results.single;
    expect(result.verdict, Verdict.skipped);
    expect(result.noteKey, 'rt.note.fridaMissing');
    expect(result.params['abi'], 'android-arm64-v8a');
    expect(enStrings['rt.note.fridaMissing'],
        contains('github.com/frida/frida/releases'));
    expect(enStrings['rt.note.fridaMissing'], contains('{abi}'));
  });

  test('an explicit --frida-server that does not exist is skipped too',
      () async {
    final report = await runFrida(runnerFor(baseAnswers()),
        serverPath: '/nowhere/frida-server');
    expect(report.results.single.verdict, Verdict.skipped);
    expect(report.results.single.noteKey, 'rt.note.fridaMissing');
  });

  test('a push that fails stops the check and still cleans up', () async {
    final runner = runnerFor(baseAnswers(), failing: <String>['push']);
    final report = await runFrida(runner);
    final result = report.results.single;
    expect(result.verdict, Verdict.inconclusive);
    expect(result.noteKey, 'rt.note.fridaPushFailed');
    expect(
        runner.commands
            .any((command) => command.contains('pkill -f frida-server')),
        isTrue);
    expect(
        runner.commands
            .any((command) => command.contains('rm -f /data/local/tmp')),
        isTrue);
  });

  test('a server that never listens is inconclusive', () async {
    final answers = baseAnswers()..remove('cat /proc/net/tcp');
    final runner = runnerFor(answers, failing: <String>['forward']);
    final report = await runFrida(runner);
    final result = report.results.single;
    expect(result.verdict, Verdict.inconclusive);
    expect(result.noteKey, 'rt.note.fridaNotListening');
    expect(runner.commands.any((command) => command.contains('pkill')), isTrue);
  });

  test('an attach followed by a crash is a reaction', () async {
    final answers = baseAnswers(
      logcat:
          '12-26 14:00:01.000  4242  4242 E AndroidRuntime: FATAL EXCEPTION: main',
    );
    final report = await runFrida(runnerFor(answers));
    final result = report.results.single;
    expect(result.verdict, Verdict.reacted);
    expect(result.noteKey, 'rt.note.crashed');
    expect(
        result.evidence
            .any((line) => line.contains('frida -U -f com.example.demo')),
        isTrue);
  });

  test('an attach followed by silence is no reaction', () async {
    final report = await runFrida(runnerFor(baseAnswers()));
    final result = report.results.single;
    expect(result.verdict, Verdict.noReaction);
    expect(result.noteKey, 'rt.note.noReaction');
  });

  test('without the frida CLI, staying up is inconclusive, not a pass',
      () async {
    final answers = baseAnswers();
    answers.remove('which frida');
    final runner = ScriptedProcessRunner((command) {
      if (command == 'which frida') {
        return ScriptedProcessRunner.out('', exitCode: 1);
      }
      for (final entry in answers.entries) {
        if (command.contains(entry.key)) {
          return ScriptedProcessRunner.out(entry.value);
        }
      }
      return null;
    });
    final report = await runFrida(runner);
    final result = report.results.single;
    expect(result.verdict, Verdict.inconclusive);
    expect(result.noteKey, 'rt.note.fridaNoSession');
  });

  test('cleanup always runs, in that order, even on a reaction', () async {
    final runner = runnerFor(baseAnswers(
      logcat: '12-26 14:00:01.000  4242  4242 I flutter : root detected',
    ));
    final report = await runFrida(runner);
    expect(report.results.single.verdict, Verdict.reacted);
    final cleanup = report.results.single.evidence
        .where((line) => line.startsWith('cleanup:'))
        .toList();
    expect(cleanup, hasLength(3));
    expect(cleanup[0], contains('pkill -f frida-server'));
    expect(
        cleanup[1], contains('rm -f /data/local/tmp/secure_app_frida_server'));
    expect(cleanup[2], contains('am force-stop com.example.demo'));
  });

  test('a physical device without --allow-device is refused', () async {
    final report = await runFrida(
      runnerFor(baseAnswers(
        devices: 'List of devices attached\nR58M12345\tdevice\n',
      )..['getprop ro.kernel.qemu'] = '0'),
      device: 'R58M12345',
    );
    final result = report.results.single;
    expect(result.verdict, Verdict.skipped);
    // The engine refuses an emulator-only check on a phone before it starts.
    expect(result.noteKey, 'rt.note.physicalRefused');
  });

  test('--download without the frida CLI says why it cannot pick a build',
      () async {
    final answers = baseAnswers();
    final runner = ScriptedProcessRunner((command) {
      if (command == 'which frida-server') {
        return ScriptedProcessRunner.out('', exitCode: 1);
      }
      if (command == 'frida --version') {
        return ScriptedProcessRunner.out('', exitCode: 1);
      }
      for (final entry in answers.entries) {
        if (command.contains(entry.key)) {
          return ScriptedProcessRunner.out(entry.value);
        }
      }
      return null;
    });
    final report = await runFrida(runner, download: true);
    final result = report.results.single;
    expect(result.verdict, Verdict.skipped);
    expect(result.noteKey, 'rt.note.fridaDownloadFailed');
    expect(result.params['reason'], contains('frida CLI is not on PATH'));
  });

  test('--download reuses a cached binary without touching the network',
      () async {
    final cache = Directory.systemTemp.createTempSync('frida_cache_run_');
    addTearDown(() => cache.deleteSync(recursive: true));
    File('${cache.path}/frida-server-16.5.9-android-arm64')
        .writeAsBytesSync(<int>[1, 2, 3]);
    final answers = baseAnswers();
    answers['frida --version'] = '16.5.9';
    final runner = ScriptedProcessRunner((command) {
      if (command == 'which frida-server') {
        return ScriptedProcessRunner.out('', exitCode: 1);
      }
      for (final entry in answers.entries) {
        if (command.contains(entry.key)) {
          return ScriptedProcessRunner.out(entry.value);
        }
      }
      return null;
    });
    final fetcher = _NoNetworkFetcher();
    final report = await runFrida(runner,
        download: true, fetcher: fetcher, cacheDir: cache.path);
    expect(fetcher.calls, 0);
    expect(
        report.results.single.evidence
            .any((line) => line.startsWith('cached:')),
        isTrue);
    expect(report.results.single.verdict, Verdict.noReaction);
  });

  test('the check is not on by default in the runtime check list', () {
    final frida = defaultRuntimeChecks().whereType<FridaReactionCheck>().single;
    expect(frida.optIn, isTrue);
    expect(frida.optInFlag, '--frida');
    expect(frida.emulatorOnly, isTrue);
  });
}
