import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

Future<List<Finding>> run(Check check, Map<String, String> files,
    {Config? config}) async {
  final dir = createProject(files);
  addTearDown(() => dir.deleteSync(recursive: true));
  return check.run(contextFor(dir, config: config));
}

void main() {
  group('StorageCheck', () {
    test('flags a token written to SharedPreferences', () async {
      final findings = await run(StorageCheck(), <String, String>{
        'lib/storage.dart': '''
import 'package:shared_preferences/shared_preferences.dart';
Future<void> save(String token) async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('auth_token', token);
}
''',
      });
      expect(findings.single.ruleId, 'SA-STORAGE-SHARED_PREFS');
      expect(findings.single.params['key'], 'auth_token');
      expect(findings.single.masvs, 'MASVS-STORAGE-1');
    });

    test('flags a token written to NSUserDefaults', () async {
      final findings = await run(StorageCheck(), <String, String>{
        'ios/Runner/AppDelegate.swift': '''
import UIKit
let defaults = UserDefaults.standard
defaults.set(token, forKey: "session_token")
''',
      });
      expect(findings.single.ruleId, 'SA-STORAGE-USER_DEFAULTS');
    });

    test('flags a token written to AsyncStorage', () async {
      final findings = await run(StorageCheck(), <String, String>{
        'src/auth.ts': '''
import AsyncStorage from '@react-native-async-storage/async-storage';
await AsyncStorage.setItem('refreshToken', token);
''',
      });
      expect(findings.single.ruleId, 'SA-STORAGE-ASYNC_STORAGE');
    });

    test('ignores non sensitive preferences', () async {
      final findings = await run(StorageCheck(), <String, String>{
        'lib/prefs.dart': '''
import 'package:shared_preferences/shared_preferences.dart';
Future<void> save() async {
  final prefs = await SharedPreferences.getInstance();
  await prefs.setString('theme_mode', 'dark');
}
''',
      });
      expect(findings, isEmpty);
    });
  });

  group('FirebaseRulesCheck', () {
    test('flags open read and write in Firestore rules', () async {
      final findings = await run(FirebaseRulesCheck(), <String, String>{
        'firestore.rules': '''
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, write: if true;
    }
    match /orders/{orderId} {
      allow read: if request.auth != null;
    }
  }
}
''',
      });
      final rules = findings.map((finding) => finding.ruleId).toSet();
      expect(
          rules,
          containsAll(<String>[
            'SA-FIREBASE-FIRESTORE_READ',
            'SA-FIREBASE-FIRESTORE_WRITE'
          ]));
      expect(
          findings
              .firstWhere((f) => f.ruleId == 'SA-FIREBASE-FIRESTORE_WRITE')
              .severity,
          Severity.critical);
      expect(
          findings
              .firstWhere((f) => f.ruleId == 'SA-FIREBASE-FIRESTORE_READ')
              .params['path'],
          '/users/{userId}');
    });

    test('flags the older allow syntax without a condition', () async {
      final findings = await run(FirebaseRulesCheck(), <String, String>{
        'storage.rules':
            'service firebase.storage { match /b/{bucket}/o { allow read, write; } }',
      });
      expect(findings.map((finding) => finding.ruleId),
          contains('SA-FIREBASE-FIRESTORE_WRITE'));
    });

    test('flags open Realtime Database rules', () async {
      final findings = await run(FirebaseRulesCheck(), <String, String>{
        'database.rules.json':
            '{"rules": {"sessions": {".read": true, ".write": true}}}',
      });
      expect(
          findings.map((finding) => finding.ruleId),
          containsAll(
              <String>['SA-FIREBASE-RTDB_READ', 'SA-FIREBASE-RTDB_WRITE']));
    });

    test('locked down rules produce nothing', () async {
      final findings = await run(FirebaseRulesCheck(), <String, String>{
        'firestore.rules': '''
service cloud.firestore {
  match /databases/{database}/documents {
    match /users/{userId} {
      allow read, write: if request.auth.uid == userId;
    }
  }
}
''',
      });
      expect(findings, isEmpty);
    });
  });

  group('BuildHygieneCheck', () {
    test('flags a release build without obfuscation', () async {
      final findings = await run(BuildHygieneCheck(), <String, String>{
        '.github/workflows/release.yml':
            'jobs:\n  b:\n    steps:\n      - run: flutter build appbundle --release\n',
      });
      expect(findings.map((finding) => finding.ruleId),
          contains('SA-BUILD-NO_OBFUSCATION'));
    });

    test('accepts a release build with obfuscation and symbols', () async {
      final findings = await run(BuildHygieneCheck(), <String, String>{
        '.github/workflows/release.yml':
            'jobs:\n  b:\n    steps:\n      - run: flutter build appbundle --release --obfuscate --split-debug-info=build/symbols\n',
      });
      expect(findings, isEmpty);
    });

    test('flags a secret passed through dart-define', () async {
      final findings = await run(BuildHygieneCheck(), <String, String>{
        'scripts/release.sh':
            'flutter build apk --obfuscate --split-debug-info=s --dart-define=API_SECRET=abc123\n',
      });
      final finding =
          findings.firstWhere((f) => f.ruleId == 'SA-BUILD-DART_DEFINE_SECRET');
      expect(finding.params['name'], 'API_SECRET');
      expect(finding.evidence, isNot(contains('abc123')));
    });

    test('flags minify disabled in the release build type', () async {
      final findings = await run(BuildHygieneCheck(), <String, String>{
        'android/app/build.gradle':
            'android {\n  buildTypes {\n    release {\n      minifyEnabled false\n    }\n  }\n}\n',
      });
      expect(findings.single.ruleId, 'SA-BUILD-MINIFY_DISABLED');
    });

    test('ignores a debug-only gradle file', () async {
      final findings = await run(BuildHygieneCheck(), <String, String>{
        'android/app/build.gradle':
            'android {\n  buildTypes {\n    release {\n      minifyEnabled true\n    }\n  }\n}\n',
      });
      expect(findings, isEmpty);
    });
  });
}
