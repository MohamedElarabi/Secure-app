import 'dart:io';

import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

void main() {
  group('Config.parse', () {
    test('defaults when the file is empty', () {
      final config = Config.parse('');
      expect(config.failOn, Severity.high);
      expect(config.disabledChecks, isEmpty);
      expect(config.offline, isFalse);
      expect(config.reportDir, 'secure_app_report');
    });

    test('reads every documented option', () {
      final config = Config.parse('''
version: 1
fail_on: medium
disabled_checks:
  - SA-BUILD
mute:
  - rule: SA-ANDROID-ALLOW_BACKUP
    path: android/app/src/main/AndroidManifest.xml
    until: 2026-06-30
    reason: "JIRA-412"
ignore_paths:
  - test/**
allowlist:
  - AIzaSyDUMMY
offline: true
report:
  dir: out/reports
data_classes:
  add:
    - id: customer_ref
      category: identity
      names: [customer_ref, custRef]
      regex: 'CUST-[0-9]{8}'
  disable:
    - amount
''');
      expect(config.failOn, Severity.medium);
      expect(config.disabledChecks, <String>['SA-BUILD']);
      expect(config.mutes, hasLength(1));
      expect(config.mutes.first.until, DateTime(2026, 6, 30));
      expect(config.ignorePaths, <String>['test/**']);
      expect(config.allowlist, <String>['AIzaSyDUMMY']);
      expect(config.offline, isTrue);
      expect(config.reportDir, 'out/reports');
      expect(
          config.dataClasses.any((spec) => spec.id == 'customer_ref'), isTrue);
      expect(config.dataClasses.any((spec) => spec.id == 'amount'), isFalse);
    });

    test('fail_on none disables the CI threshold', () {
      expect(Config.parse('fail_on: none').failOn, isNull);
    });

    test('rejects an unknown severity', () {
      expect(() => Config.parse('fail_on: sometimes'),
          throwsA(isA<ConfigException>()));
    });

    test('rejects a malformed date', () {
      expect(
        () =>
            Config.parse('mute:\n  - rule: SA-BUILD\n    until: next month\n'),
        throwsA(isA<ConfigException>()),
      );
    });

    test('rejects a mute without a rule', () {
      expect(
        () => Config.parse('mute:\n  - until: 2026-06-30\n'),
        throwsA(isA<ConfigException>()),
      );
    });

    test('rejects invalid YAML', () {
      expect(() => Config.parse('fail_on: [unclosed'),
          throwsA(isA<ConfigException>()));
    });

    test('loads secure_app.yaml from a project directory', () {
      final dir = Directory.systemTemp.createTempSync('secure_app_cfg_');
      addTearDown(() => dir.deleteSync(recursive: true));
      File('${dir.path}/secure_app.yaml').writeAsStringSync('fail_on: low\n');
      expect(Config.loadFromDirectory(dir.path).failOn, Severity.low);
      expect(Config.loadFromDirectory('${dir.path}/missing').failOn,
          Severity.high);
    });
  });

  group('MuteRule', () {
    test('matches rule and optional path glob', () {
      final rule =
          MuteRule(rule: 'SA-BUILD-MINIFY_DISABLED', path: 'android/**');
      expect(
          rule.matches('SA-BUILD-MINIFY_DISABLED', 'android/app/build.gradle'),
          isTrue);
      expect(rule.matches('SA-BUILD-MINIFY_DISABLED', 'ios/Runner/Info.plist'),
          isFalse);
      expect(
          rule.matches('SA-DEPS-STALE', 'android/app/build.gradle'), isFalse);
    });

    test('expires the day after until', () {
      final rule = MuteRule(rule: 'SA-BUILD', until: DateTime(2026, 6, 30));
      expect(rule.isExpired(DateTime(2026, 6, 30, 23, 59)), isFalse);
      expect(rule.isExpired(DateTime(2026, 7, 1)), isTrue);
    });

    test('a mute without a date never expires', () {
      expect(
          const MuteRule(rule: 'SA-BUILD').isExpired(DateTime(2030)), isFalse);
    });
  });

  test('the generated config parses back with the same values', () {
    final config = Config.parse(Config.toYaml());
    expect(config.failOn, Severity.high);
    expect(config.ignorePaths, isNotEmpty);
    expect(config.offline, isFalse);
  });

  test('the generated config disables nothing by default', () {
    expect(Config.parse(Config.toYaml()).disabledChecks, isEmpty);
  });
}
