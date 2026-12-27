import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

void main() {
  group('ScanEngine thresholds', () {
    test('passes when nothing reaches fail_on', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('fail_on: high\n');
      final engine = ScanEngine(config: config, checks: <Check>[
        FakeCheck(
            'SA-TEST', <Finding>[sampleFinding(severity: Severity.medium)]),
      ]);
      final result = await engine.scan(contextFor(dir, config: config));
      expect(result.shouldFail, isFalse);
      expect(result.exitCode, 0);
      expect(result.failing, isEmpty);
    });

    test('fails when a finding reaches fail_on', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('fail_on: high\n');
      final engine = ScanEngine(config: config, checks: <Check>[
        FakeCheck('SA-TEST', <Finding>[sampleFinding(severity: Severity.high)]),
      ]);
      final result = await engine.scan(contextFor(dir, config: config));
      expect(result.shouldFail, isTrue);
      expect(result.exitCode, 1);
    });

    test('fail_on none never fails the build', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('fail_on: none\n');
      final engine = ScanEngine(config: config, checks: <Check>[
        FakeCheck(
            'SA-TEST', <Finding>[sampleFinding(severity: Severity.critical)]),
      ]);
      final result = await engine.scan(contextFor(dir, config: config));
      expect(result.shouldFail, isFalse);
      expect(result.total, 1);
    });

    test('sorts findings by severity, then file and line', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final engine = ScanEngine(config: Config.defaults(), checks: <Check>[
        FakeCheck('SA-TEST', <Finding>[
          sampleFinding(
              ruleId: 'R-LOW', severity: Severity.low, file: 'a.dart', line: 9),
          sampleFinding(
              ruleId: 'R-CRIT',
              severity: Severity.critical,
              file: 'z.dart',
              line: 2),
          sampleFinding(
              ruleId: 'R-MED',
              severity: Severity.medium,
              file: 'b.dart',
              line: 5),
        ]),
      ]);
      final result = await engine.scan(contextFor(dir));
      expect(result.findings.map((finding) => finding.ruleId),
          <String>['R-CRIT', 'R-MED', 'R-LOW']);
    });

    test('deduplicates identical findings', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final engine = ScanEngine(config: Config.defaults(), checks: <Check>[
        FakeCheck('SA-TEST', <Finding>[sampleFinding(), sampleFinding()]),
      ]);
      final result = await engine.scan(contextFor(dir));
      expect(result.total, 1);
    });
  });

  group('ScanEngine config', () {
    test('a disabled check is skipped and reported', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('disabled_checks:\n  - SA-TEST\n');
      final engine = ScanEngine(config: config, checks: <Check>[
        FakeCheck('SA-TEST', <Finding>[sampleFinding()]),
      ]);
      final result = await engine.scan(contextFor(dir, config: config));
      expect(result.total, 0);
      expect(result.skipped.single.reasonKey, 'skip.checkDisabled');
      expect(result.checksRun, isEmpty);
    });

    test('a muted finding is hidden but still listed', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('''
mute:
  - rule: SA-SECRET-TEST
    until: 2027-01-01
    reason: "waiting on rotation"
''');
      final engine = ScanEngine(config: config, checks: <Check>[
        FakeCheck('SA-TEST', <Finding>[sampleFinding()]),
      ]);
      final result = await engine.scan(contextFor(dir, config: config));
      expect(result.total, 0);
      expect(result.muted.single.finding.ruleId, 'SA-SECRET-TEST');
      expect(result.muted.single.reason, 'waiting on rotation');
    });

    test('an expired mute reports the finding and a note', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('''
mute:
  - rule: SA-SECRET-TEST
    until: 2026-01-01
''');
      final engine = ScanEngine(config: config, checks: <Check>[
        FakeCheck('SA-TEST', <Finding>[sampleFinding()]),
      ]);
      final result = await engine.scan(contextFor(dir, config: config));
      expect(result.findings.map((finding) => finding.ruleId),
          containsAll(<String>['SA-SECRET-TEST', 'SA-CONFIG-MUTE-EXPIRED']));
    });

    test('a check that does not support the project type is skipped', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final engine = ScanEngine(config: Config.defaults(), checks: <Check>[
        FakeCheck('SA-RN', <Finding>[sampleFinding()],
            supported: <ProjectType>{ProjectType.reactNative}),
      ]);
      final result =
          await engine.scan(contextFor(dir, type: ProjectType.flutter));
      expect(result.total, 0);
      expect(result.skipped.single.reasonKey, 'skip.unsupportedType');
      expect(result.skipped.single.params['type'], 'flutter');
    });

    test('a check that throws is skipped, not fatal', () async {
      final dir =
          createProject(<String, String>{'lib/main.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final engine = ScanEngine(
          config: Config.defaults(), checks: <Check>[_ThrowingCheck()]);
      final result = await engine.scan(contextFor(dir));
      expect(result.total, 0);
      expect(result.skipped.single.reasonKey, 'skip.checkFailed');
    });

    test('ignored paths are dropped', () async {
      final dir =
          createProject(<String, String>{'test/a.dart': 'void main() {}\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('ignore_paths:\n  - test/**\n');
      final engine = ScanEngine(config: config, checks: <Check>[
        FakeCheck('SA-TEST', <Finding>[sampleFinding(file: 'test/a.dart')]),
      ]);
      final result = await engine.scan(contextFor(dir, config: config));
      expect(result.total, 0);
    });
  });

  test('project type is detected from pubspec.yaml', () {
    final dir = createProject(<String, String>{
      'pubspec.yaml': 'name: demo\nflutter:\n  uses-material-design: true\n',
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final context = contextFor(dir, type: null);
    expect(context.project.type, ProjectType.flutter);
    expect(context.project.name, 'demo');
  });

  test('project type can be forced', () {
    final dir = createProject(<String, String>{'pubspec.yaml': 'name: demo\n'});
    addTearDown(() => dir.deleteSync(recursive: true));
    final context = contextFor(dir, type: ProjectType.reactNative);
    expect(context.project.type, ProjectType.reactNative);
    expect(context.project.evidence, contains('--type'));
  });
}

class _ThrowingCheck extends Check {
  @override
  String get id => 'SA-BOOM';

  @override
  List<String> get ruleIds => const <String>['SA-BOOM'];

  @override
  Set<ProjectType> get supportedTypes =>
      const <ProjectType>{ProjectType.flutter};

  @override
  Future<List<Finding>> run(ScanContext context) async =>
      throw StateError('boom');
}
