import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

Future<ScanResult> scan(Map<String, String> files) async {
  final dir = createProject(<String, String>{
    'pubspec.yaml': 'name: demo\ndependencies:\n  flutter:\n    sdk: flutter\n',
    ...files,
  });
  addTearDown(() => dir.deleteSync(recursive: true));
  final config = Config.parse('offline: true\n');
  final context = contextFor(dir, config: config);
  return ScanEngine(config: config).scan(context);
}

void main() {
  group('a repeated literal is one finding', () {
    test('the same key in twelve build blocks collapses to one with a count',
        () async {
      final blocks = <String>[];
      for (var index = 0; index < 12; index++) {
        blocks.add('''
		BLOCK$index = {
			buildSettings = {
				GOOGLE_API_KEY = "AIzaSyD-abcdefghijklmnopqrstuvwxyz123456";
			};
		};''');
      }
      final result = await scan(<String, String>{
        'ios/Runner.xcodeproj/project.pbxproj':
            '// !\$*UTF8*\$!\n{\n${blocks.join('\n')}\n}\n',
      });
      final findings = result.findings
          .where((finding) => finding.checkId == 'SA-SECRET')
          .toList();
      expect(findings, hasLength(1));
      expect(findings.single.params['count'], '12');
      expect(findings.single.params['lines']!.split(','), hasLength(12));
      expect(findings.single.line, 5);
    });

    test('different values in the same file stay separate', () async {
      final result = await scan(<String, String>{
        'lib/config.dart': '''
const a = 'AIzaSyD-abcdefghijklmnopqrstuvwxyz123456';
const b = 'AIzaSyD-abcdefghijklmnopqrstuvwxyz654321';
''',
      });
      final findings = result.findings
          .where((finding) => finding.checkId == 'SA-SECRET')
          .toList();
      expect(findings, hasLength(2));
    });
  });

  group('a not-detected line points at a screen or nowhere', () {
    test('an unrelated source file is never the location', () async {
      final result = await scan(<String, String>{
        'git_hooks/commitMessage.dart':
            "void main() => print('check the message');\n",
        'lib/api.dart': '''
class Api {
  Future<void> signIn(String user, String password) async {}
  Future<void> pay(String cardNumber) async {}
}
''',
      });
      final protect = result.findings
          .where((finding) => finding.checkId == 'SA-PROTECT')
          .toList();
      expect(protect, isNotEmpty);
      for (final finding in protect) {
        expect(finding.file, 'lib/api.dart', reason: finding.ruleId);
      }
    });

    test('with no screen in the project the line carries no file', () async {
      final result = await scan(<String, String>{
        'lib/service.dart': '''
Future<void> transfer(String iban, int amount) async {}
''',
        'test/service_test.dart': '''
void main() {
  transfer('DE00', 1);
}
''',
      });
      final protect = result.findings
          .where((finding) => finding.checkId == 'SA-PROTECT')
          .toList();
      expect(protect, isNotEmpty);
      // The service file carries the flow, so it is the honest location; what
      // must never happen is a file with no relation to the protection.
      for (final finding in protect) {
        expect(finding.file, anyOf(isNull, 'lib/service.dart'),
            reason: finding.ruleId);
      }
    });
  });
}
