import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const String vulnerableRoot = 'test/fixtures/vulnerable_flutter_app';

/// Runs a fix plan over a throwaway project.
Future<FixPlan> planFor(
  Directory dir, {
  Config? config,
  String? onlyRule,
  String? onlyCategory,
}) async {
  final effective = config ?? Config.parse('offline: true\n');
  final context = ScanContext.create(dir.path,
      config: effective, now: DateTime(2026, 12, 25, 21));
  return FixEngine(config: effective)
      .plan(context, onlyRule: onlyRule, onlyCategory: onlyCategory);
}

String read(Directory dir, String path) =>
    File(p.join(dir.path, path)).readAsStringSync();

bool gitAvailable() {
  try {
    return Process.runSync('git', <String>['--version']).exitCode == 0;
  } on ProcessException {
    return false;
  }
}

void initRepo(Directory dir) {
  for (final args in <List<String>>[
    <String>['init', '-q'],
    <String>['add', '-A'],
    <String>[
      '-c',
      'user.email=test@example.test',
      '-c',
      'user.name=test',
      'commit',
      '-qm',
      'fixture'
    ],
  ]) {
    Process.runSync('git', args, workingDirectory: dir.path);
  }
}

const String manifestSource =
    '''<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.demo">
    <application
        android:label="Demo"
        android:allowBackup="true"
        android:usesCleartextTraffic="true"
        android:debuggable="true">
        <activity android:name=".MainActivity" android:exported="true" />
    </application>
</manifest>
''';

const String manifestWithoutBackup =
    '''<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.demo">
    <application
        android:label="Demo">
        <activity android:name=".MainActivity" />
    </application>
</manifest>
''';

const String gradleSource = '''android {
    buildTypes {
        release {
            minifyEnabled false
            shrinkResources false
        }
    }
}
''';

const String pubspecSource = '''name: demo_app
dependencies:
  flutter:
    sdk: flutter
''';

const String releaseWorkflow = '''jobs:
  build:
    steps:
      - run: flutter build appbundle --release
''';

void main() {
  group('Android manifest fixer', () {
    test('sets allowBackup to false', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-ANDROID-ALLOW_BACKUP');
      final change = plan.changedFiles.single;
      expect(change.after, contains('android:allowBackup="false"'));
      expect(change.after, isNot(contains('android:allowBackup="true"')));
      expect(plan.withStatus(FixStatus.autoFixed), hasLength(1));
    });

    test('sets usesCleartextTraffic to false', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-ANDROID-CLEARTEXT');
      expect(plan.changedFiles.single.after,
          contains('android:usesCleartextTraffic="false"'));
    });

    test('removes android:debuggable', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-ANDROID-DEBUGGABLE');
      expect(plan.changedFiles.single.after, isNot(contains('debuggable')));
    });

    test('adds allowBackup="false" when the attribute is missing', () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml': pubspecSource,
        'android/app/src/main/AndroidManifest.xml': manifestWithoutBackup,
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-ANDROID-BACKUP_RULES');
      final after = plan.changedFiles.single.after;
      expect(after, contains('android:allowBackup="false"'));
      expect(after, contains('android:label="Demo"'));
    });

    test('leaves a file it cannot parse untouched and says why', () async {
      const broken =
          '<network-security-config>\n    <base-config cleartextTrafficPermitted="true">\n';
      final dir = createProject(<String, String>{
        'pubspec.yaml': pubspecSource,
        'android/app/src/main/res/xml/network_security_config.xml': broken,
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-ANDROID-CLEARTEXT_CONFIG');
      expect(plan.changedFiles, isEmpty);
      expect(plan.skippedFiles.single.reasonKey, 'fix.reason.unparsable');
      expect(
          read(dir, 'android/app/src/main/res/xml/network_security_config.xml'),
          broken);
    });

    test('edits the release build type only', () async {
      final dir = createProject(
          <String, String>{'android/app/build.gradle': gradleSource});
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-BUILD-MINIFY_DISABLED');
      final after = plan.changedFiles.single.after;
      expect(after, contains('minifyEnabled true'));
      expect(after, contains('shrinkResources true'));
    });

    test('skips a minify setting outside a release block', () async {
      final dir = createProject(<String, String>{
        'android/app/build.gradle':
            'android {\n    buildTypes {\n        debug {\n            minifyEnabled false\n        }\n    }\n}\n',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-BUILD-MINIFY_DISABLED');
      expect(plan.changedFiles, isEmpty);
      expect(plan.withStatus(FixStatus.manual).single.reasonKey,
          'fix.reason.noReleaseBlock');
    });
  });

  group('Network security config fixer', () {
    test('turns cleartext off in a base-config that covers all domains',
        () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/res/xml/network_security_config.xml':
            '''<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true" />
</network-security-config>
''',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-ANDROID-CLEARTEXT_CONFIG');
      final after = plan.changedFiles.single.after;
      expect(
          after, contains('<base-config cleartextTrafficPermitted="false" />'));
    });

    test('leaves a named domain alone and explains why', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/res/xml/network_security_config.xml':
            '''<network-security-config>
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="true">api.internal.test</domain>
    </domain-config>
</network-security-config>
''',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-ANDROID-CLEARTEXT_CONFIG');
      expect(plan.changedFiles, isEmpty);
      expect(plan.withStatus(FixStatus.manual).single.reasonKey,
          'fix.reason.cleartextNamedDomain');
    });
  });

  group('Build script fixer', () {
    test('adds the obfuscation flags to a CI build command', () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml': pubspecSource,
        '.github/workflows/release.yml': releaseWorkflow,
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-BUILD-NO_OBFUSCATION');
      final after = plan.changedFiles.single.after;
      expect(
          after,
          contains(
              'flutter build appbundle --obfuscate --split-debug-info=build/symbols --release'));
    });

    test('says what to add when the build command is not editable', () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml': pubspecSource,
        'build.sh': 'set -e\necho "flutter build apk"\n',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-BUILD-NO_OBFUSCATION');
      // The command sits inside a quoted echo, so the tool cannot edit the line
      // without changing what the shell prints: it must hand back the exact
      // flags instead.
      expect(plan.withStatus(FixStatus.manual).single.reasonKey,
          'fix.reason.noBuildCommand');
      expect(plan.changedFiles, isEmpty);
    });
  });

  group('Credential file fixer', () {
    test('adds a flagged credential file to .gitignore and asks for rotation',
        () async {
      final dir = createProject(<String, String>{
        'assets/service-account.json':
            '{\n  "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIB\\n-----END PRIVATE KEY-----\\n"\n}\n',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir);
      final gitignore =
          plan.changedFiles.singleWhere((file) => file.path == '.gitignore');
      expect(gitignore.after, contains('assets/service-account.json'));
      final entry = plan.withStatus(FixStatus.autoFixed).single;
      expect(entry.rotate, isTrue);
      expect(entry.reasonKey, 'fix.edit.gitignoreCredential');
    });

    test('does not add the same file twice', () async {
      final dir = createProject(<String, String>{
        'assets/service-account.json':
            '{\n  "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIB\\n-----END PRIVATE KEY-----\\n"\n}\n',
        '.gitignore': 'build/\nassets/service-account.json\n',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir);
      expect(plan.changedFiles, isEmpty);
      expect(plan.withStatus(FixStatus.manual).single.reasonKey,
          'fix.reason.credentialAlreadyIgnored');
    });
  });

  group('Manual and patch only', () {
    test('a hardcoded secret stays manual and is never rewritten', () async {
      final dir = createProject(<String, String>{
        'lib/config.dart':
            "class Config {\n  static const key = 'AKIAZ7Q2XK4M9PLR3TUV';\n}\n",
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir);
      expect(plan.changedFiles, isEmpty);
      expect(plan.withStatus(FixStatus.manual).single.reasonKey,
          'fix.reason.secret');
      expect(read(dir, 'lib/config.dart'), contains('AKIAZ7Q2XK4M9PLR3TUV'));
    });

    test('a plain http endpoint produces a patch that is not applied',
        () async {
      final dir = createProject(<String, String>{
        'lib/api.dart': "const base = 'http://api.example.test/v1';\n",
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyRule: 'SA-DATA-CLEARTEXT-ENDPOINT');
      final entry = plan.withStatus(FixStatus.patchAvailable).single;
      expect(
          entry.edits.single
              .transform("const base = 'http://api.example.test/v1';\n"),
          "const base = 'https://api.example.test/v1';\n");
      expect(plan.changedFiles, isEmpty);
    });

    test('--category narrows the plan to one check', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource,
        'lib/config.dart':
            "class Config {\n  static const key = 'AKIAZ7Q2XK4M9PLR3TUV';\n}\n",
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final plan = await planFor(dir, onlyCategory: 'SA-SECRET');
      expect(
          plan.entries.every((entry) => entry.finding.checkId == 'SA-SECRET'),
          isTrue);
      expect(plan.changedFiles, isEmpty);
    });
  });

  group('Safety model', () {
    test('a dry run writes nothing', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final before = read(dir, 'android/app/src/main/AndroidManifest.xml');
      final plan = await planFor(dir);
      expect(plan.changedFiles, isNotEmpty);
      expect(plan.applied, isFalse);
      expect(read(dir, 'android/app/src/main/AndroidManifest.xml'), before);
    });

    test('applying twice changes nothing the second time', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource,
        'android/app/build.gradle': gradleSource,
        '.github/workflows/release.yml': releaseWorkflow,
        'assets/service-account.json':
            '{\n  "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIB\\n-----END PRIVATE KEY-----\\n"\n}\n',
      });
      addTearDown(() => dir.deleteSync(recursive: true));

      final first = await planFor(dir);
      final written = FixApplier.apply(first);
      expect(written, isNotEmpty);

      final snapshot = <String, String>{
        for (final path in written) path: read(dir, path),
      };
      final second = await planFor(dir);
      expect(second.changedFiles, isEmpty, reason: 'second plan must be empty');
      expect(FixApplier.apply(second), isEmpty);
      for (final entry in snapshot.entries) {
        expect(read(dir, entry.key), entry.value,
            reason: '${entry.key} changed on the second run');
      }
    });

    test('a dirty git working tree stops --apply and leaves files alone',
        () async {
      if (!gitAvailable()) {
        markTestSkipped('git is not installed');
        return;
      }
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource,
        'README.md': 'demo\n',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      initRepo(dir);
      // An uncommitted edit, exactly the state the check exists for.
      File(p.join(dir.path, 'README.md'))
          .writeAsStringSync('demo\nuncommitted work\n');

      final out = StringBuffer();
      final err = StringBuffer();
      final code =
          await SecureAppCli(output: out, errorOutput: err, colorEnabled: false)
              .run(<String>['fix', dir.path, '--apply', '--offline']);
      expect(code, ExitCodes.refused);
      expect(err.toString(), contains('Refusing to run'));
      expect(read(dir, 'android/app/src/main/AndroidManifest.xml'),
          manifestSource);
    });

    test('the dirty path list keeps the whole path', () async {
      if (!gitAvailable()) {
        markTestSkipped('git is not installed');
        return;
      }
      final dir = createProject(<String, String>{'README.md': 'demo\n'});
      addTearDown(() => dir.deleteSync(recursive: true));
      initRepo(dir);
      File(p.join(dir.path, 'README.md')).writeAsStringSync('changed\n');
      final state = GitStatus.read(dir.path);
      expect(state.isRepository, isTrue);
      expect(state.dirtyPaths, <String>['README.md']);
    });

    test('--force applies the fix on a dirty tree', () async {
      if (!gitAvailable()) {
        markTestSkipped('git is not installed');
        return;
      }
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource,
        'README.md': 'demo\n',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      initRepo(dir);
      File(p.join(dir.path, 'README.md'))
          .writeAsStringSync('demo\nuncommitted work\n');

      final out = StringBuffer();
      final code = await SecureAppCli(
              output: out, errorOutput: StringBuffer(), colorEnabled: false)
          .run(<String>['fix', dir.path, '--apply', '--offline', '--force']);
      expect(code, isNot(ExitCodes.refused));
      expect(read(dir, 'android/app/src/main/AndroidManifest.xml'),
          contains('android:allowBackup="false"'));
    });

    test('a muted finding is not fixed', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('''
offline: true
mute:
  - rule: SA-ANDROID-ALLOW_BACKUP
    until: 2030-01-01
''');
      final plan = await planFor(dir,
          config: config, onlyRule: 'SA-ANDROID-ALLOW_BACKUP');
      expect(plan.entries, isEmpty);
      expect(plan.changedFiles, isEmpty);
    });

    test('a disabled check is not fixed', () async {
      final dir = createProject(<String, String>{
        'android/app/src/main/AndroidManifest.xml': manifestSource
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final config =
          Config.parse('offline: true\ndisabled_checks:\n  - SA-ANDROID\n');
      final plan = await planFor(dir, config: config);
      expect(plan.entries, isEmpty);
      expect(plan.changedFiles, isEmpty);
    });
  });

  group('Unified diff', () {
    test('renders one hunk with context', () {
      final diff =
          unifiedDiff('a.txt', 'one\ntwo\nthree\n', 'one\nTWO\nthree\n');
      final text = diff.render();
      expect(text, contains('--- a/a.txt'));
      expect(text, contains('+++ b/a.txt'));
      expect(text, contains('@@ -1,3 +1,3 @@'));
      expect(text, contains('-two'));
      expect(text, contains('+TWO'));
      expect(diff.added, 1);
      expect(diff.removed, 1);
    });

    test('an unchanged file has no hunks', () {
      expect(unifiedDiff('a.txt', 'same\n', 'same\n').isEmpty, isTrue);
    });
  });

  group('The vulnerable fixture', () {
    test(
        'every auto-fixable rule in the fixture is fixed, and the rest is manual',
        () async {
      final config = Config.parse('offline: true\n');
      final context = ScanContext.create(vulnerableRoot,
          config: config, now: DateTime(2026, 12, 25, 21));
      final plan = await FixEngine(config: config).plan(context);
      final rules = plan
          .withStatus(FixStatus.autoFixed)
          .map((entry) => entry.finding.ruleId)
          .toSet();
      expect(
          rules,
          containsAll(<String>[
            'SA-ANDROID-ALLOW_BACKUP',
            'SA-ANDROID-CLEARTEXT',
            'SA-ANDROID-DEBUGGABLE',
            'SA-BUILD-MINIFY_DISABLED',
            'SA-BUILD-NO_OBFUSCATION',
            'SA-SECRET-PRIVATE_KEY',
          ]));
      final manualRules = plan
          .withStatus(FixStatus.manual)
          .map((entry) => entry.finding.ruleId)
          .toSet();
      expect(
          manualRules,
          containsAll(<String>[
            'SA-SECRET-AWS_ACCESS_KEY',
            'SA-FIREBASE-FIRESTORE_WRITE',
            'SA-IOS-ATS_ARBITRARY_LOADS',
            'SA-DATA-LOG',
          ]));
      // The fixture is a checked in test project: the plan must not write to it.
      expect(plan.applied, isFalse);
    });

    test('the fixture plan is stable and its diffs parse as a patch', () async {
      final config = Config.parse('offline: true\n');
      final context = ScanContext.create(vulnerableRoot,
          config: config, now: DateTime(2026, 12, 25, 21));
      final plan = await FixEngine(config: config).plan(context);
      for (final file in plan.changedFiles) {
        final diff = unifiedDiff(file.path, file.before, file.after);
        expect(diff.isEmpty, isFalse, reason: file.path);
        expect(diff.render(), contains('@@ -'));
      }
    });
  });
}
