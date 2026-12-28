import 'dart:convert';
import 'dart:io';

import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

class CliRun {
  CliRun(this.code, this.out, this.err);

  final int code;
  final String out;
  final String err;
}

Future<CliRun> runCli(List<String> args) async {
  final out = StringBuffer();
  final err = StringBuffer();
  final cli = SecureAppCli(output: out, errorOutput: err, colorEnabled: false);
  final code = await cli.run(args);
  return CliRun(code, out.toString(), err.toString());
}

void main() {
  test('--version prints the version', () async {
    final result = await runCli(<String>['--version']);
    expect(result.code, 0);
    expect(result.out, contains('secure_app 0.4.0'));
  });

  test('--help explains the commands', () async {
    final result = await runCli(<String>['--help']);
    expect(result.code, 0);
    expect(result.out, contains('scan'));
    expect(result.out, contains('init'));
    expect(result.out, contains('checks'));
  });

  test('checks lists every check and rule', () async {
    final result = await runCli(<String>['checks']);
    expect(result.code, 0);
    for (final check in defaultChecks()) {
      expect(result.out, contains(check.id));
    }
  });

  test('init writes a config file and refuses to overwrite without --force',
      () async {
    final dir = Directory.systemTemp.createTempSync('secure_app_cli_');
    addTearDown(() => dir.deleteSync(recursive: true));
    final first = await runCli(<String>['init', '--path', dir.path]);
    expect(first.code, 0);
    final file = File('${dir.path}/secure_app.yaml');
    expect(file.existsSync(), isTrue);
    expect(Config.parse(file.readAsStringSync()).failOn, Severity.high);

    expect((await runCli(<String>['init', '--path', dir.path])).code, 2);
    expect((await runCli(<String>['init', '--path', dir.path, '--force'])).code,
        0);
  });

  test('scan --format json prints only JSON on stdout', () async {
    final result = await runCli(<String>[
      'scan',
      'test/fixtures/vulnerable_flutter_app',
      '--offline',
      '--format',
      'json',
    ]);
    expect(result.code, 1);
    final decoded = jsonDecode(result.out) as Map<String, dynamic>;
    expect(decoded['summary']['total'], greaterThan(40));
    expect(decoded['project']['type'], 'flutter');
  });

  test('--fail-on none makes the same scan exit 0', () async {
    final result = await runCli(<String>[
      'scan',
      'test/fixtures/vulnerable_flutter_app',
      '--offline',
      '--format',
      'json',
      '--fail-on',
      'none',
    ]);
    expect(result.code, 0);
  });

  test('--lang ar localizes the console report', () async {
    final result = await runCli(<String>[
      'scan',
      'test/fixtures/safe_flutter_app',
      '--offline',
      '--lang',
      'ar',
    ]);
    expect(result.code, 0);
    expect(result.out, contains('ناجح'));
  });

  test('a malformed --pin is a usage error', () async {
    final result = await runCli(<String>[
      'scan',
      'test/fixtures/noisy_flutter_app',
      '--offline',
      '--pin',
      'nohost'
    ]);
    expect(result.code, 2);
    expect(result.err, contains('--pin host=PIN'));
  });

  test('an unknown --type is a usage error', () async {
    final result = await runCli(<String>['scan', '.', '--type', 'kmp']);
    expect(result.code, 2);
    expect(result.err, contains('Unknown --type'));
  });

  test('a missing directory is a usage error', () async {
    final result = await runCli(<String>['scan', '/definitely/not/here']);
    expect(result.code, 2);
    expect(result.err, contains('Not a directory'));
  });

  test('--format all writes both report files', () async {
    final dir = Directory.systemTemp.createTempSync('secure_app_out_');
    addTearDown(() => dir.deleteSync(recursive: true));
    final result = await runCli(<String>[
      'scan',
      'test/fixtures/vulnerable_flutter_app',
      '--offline',
      '--format',
      'all',
      '--output',
      dir.path,
    ]);
    expect(result.code, 1);
    expect(File('${dir.path}/secure_app_report.html').existsSync(), isTrue);
    expect(File('${dir.path}/secure_app_report.json').existsSync(), isTrue);
    expect(File('${dir.path}/secure_app_report.html').readAsStringSync(),
        contains('lang-ar'));
  });

  test('a config file can mute a rule', () async {
    final dir = Directory.systemTemp.createTempSync('secure_app_mute_');
    addTearDown(() => dir.deleteSync(recursive: true));
    File('${dir.path}/secure_app.yaml').writeAsStringSync('''
fail_on: critical
mute:
  - rule: SA-SECRET-AWS_ACCESS_KEY
    until: 2027-01-01
    reason: "rotation scheduled"
''');
    final result = await runCli(<String>[
      'scan',
      'test/fixtures/vulnerable_flutter_app',
      '--offline',
      '--format',
      'json',
      '--config',
      '${dir.path}/secure_app.yaml',
    ]);
    final decoded = jsonDecode(result.out) as Map<String, dynamic>;
    expect(decoded['summary']['muted'], greaterThan(0));
    final rules =
        (decoded['findings'] as List).map((finding) => finding['rule']).toSet();
    expect(rules, isNot(contains('SA-SECRET-AWS_ACCESS_KEY')));
  });

  test('deps lists the command and refuses a directory that is not one',
      () async {
    final help = await runCli(<String>['--help']);
    expect(help.out, contains('deps'));

    final missing = await runCli(<String>['deps', 'does-not-exist']);
    expect(missing.code, 2);
    expect(missing.err, contains('Not a directory'));
  });

  test('deps says so plainly when there is no lockfile to read', () async {
    final root = Directory.systemTemp.createTempSync('secure_app_deps_cli_');
    addTearDown(() => root.deleteSync(recursive: true));
    File('${root.path}/pubspec.yaml').writeAsStringSync('name: sample\n');

    final result =
        await runCli(<String>['deps', root.path, '--format', 'console']);
    expect(result.code, 0);
    expect(result.out, contains('pubspec.lock'));
  });
}
