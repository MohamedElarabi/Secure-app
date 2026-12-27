import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const String noisyRoot = 'test/fixtures/noisy_flutter_app';

Future<ScanResult> scanNoisy() async {
  final config = Config.parse('offline: true\n');
  final context = ScanContext.create(noisyRoot,
      config: config, now: DateTime(2026, 12, 25, 21));
  return ScanEngine(config: config).scan(context);
}

void main() {
  group('the noisy fixture', () {
    test('reports only the protections the app really lacks', () async {
      final result = await scanNoisy();
      final rules = result.findings.map((finding) => finding.ruleId).toSet();
      expect(rules, <String>{
        'SA-PROTECT-NO_PINNING',
        'SA-PROTECT-NO_ROOT_DETECTION',
        'SA-PROTECT-NO_DEBUGGER_CHECK',
        'SA-PROTECT-NO_SCREENSHOT_PROTECTION',
        'SA-PROTECT-NO_CLIPBOARD_PROTECTION',
        'SA-PROTECT-NO_INTEGRITY',
        'SA-PROTECT-NO_VPN_DETECTION',
      });
      expect(result.findings, hasLength(7));
      expect(
          result.findings.where((finding) => finding.severity == Severity.high),
          hasLength(1));
    });

    test('never reports a constant name as a secret', () async {
      final result = await scanNoisy();
      final secretRules = result.findings
          .where((finding) => finding.checkId == 'SA-SECRET')
          .map((finding) => finding.ruleId)
          .toSet();
      expect(secretRules, isEmpty);
    });

    test('never scans generated build output', () async {
      final result = await scanNoisy();
      for (final finding in result.findings) {
        final file = finding.file ?? '';
        expect(file, isNot(contains('.cxx')));
        expect(file, isNot(contains('build/')));
        expect(file, isNot(contains('node_modules')));
        expect(file, isNot(contains('Pods')));
      }
    });

    test('the walk skips generated directories outright', () {
      final config = Config.parse('offline: true\n');
      final context = ScanContext.create(noisyRoot, config: config);
      final paths = context.files.map((file) => file.relativePath).toList();
      expect(paths, contains('lib/main.dart'));
      expect(paths, contains('lib/constants.dart'));
      expect(paths.where((path) => path.contains('.cxx')), isEmpty);
      expect(paths.where((path) => path.startsWith('build/')), isEmpty);
      expect(paths.where((path) => path.contains('node_modules')), isEmpty);
      expect(paths.where((path) => path.contains('Pods')), isEmpty);
    });
  });

  group('what a declared package proves', () {
    test('listing a pinning package does not count as pinning', () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml': '''
name: declared_only
dependencies:
  flutter:
    sdk: flutter
  http_certificate_pinning: ^3.0.1
  local_auth: ^2.3.0
  screenshot: ^3.0.0
  flutter_secure_storage: ^9.2.2
''',
        'lib/main.dart': '''
import 'package:flutter/material.dart';

void main() => runApp(const MaterialApp(home: Text('hello')));

class Api {
  Future<void> signIn(String user, String password) async {}
  Future<void> pay(String cardNumber) async {}
}
''',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('offline: true\n');
      final context = contextFor(dir, config: config);
      final result =
          await ScanEngine(config: config, checks: <Check>[ProtectionCheck()])
              .scan(context);
      final rules = result.findings.map((finding) => finding.ruleId).toSet();
      expect(
          rules,
          containsAll(<String>[
            'SA-PROTECT-NO_PINNING',
            'SA-PROTECT-NO_ROOT_DETECTION',
            'SA-PROTECT-NO_SCREENSHOT_PROTECTION',
          ]));
    });

    test('calling the real API does count', () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml': '''
name: calls_api
dependencies:
  flutter:
    sdk: flutter
''',
        'lib/main.dart': '''
class Api {
  Future<void> signIn(String user, String password) async {}
}
''',
        'android/app/src/main/res/xml/network_security_config.xml': '''
<network-security-config>
  <domain-config>
    <domain>api.demo.test</domain>
    <pin-set><pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin></pin-set>
  </domain-config>
</network-security-config>
''',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('offline: true\n');
      final context = contextFor(dir, config: config);
      final result =
          await ScanEngine(config: config, checks: <Check>[ProtectionCheck()])
              .scan(context);
      final rules = result.findings.map((finding) => finding.ruleId).toSet();
      expect(rules, isNot(contains('SA-PROTECT-NO_PINNING')));
    });
  });

  group('constants are not secrets', () {
    test('path, route and endpoint constants produce no finding', () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml':
            'name: constants\ndependencies:\n  flutter:\n    sdk: flutter\n',
        'lib/constants.dart': '''
class Assets {
  static const String IC_SAVING_PASSWORD = 'assets/icons/ic_saving_password.png';
  static const String CARD_PAN_ICON = 'assets/icons/card_pan.png';
  static const String API_TOKEN = 'https://api.demo.test/v1/token';
  static const String VERIFY_TOKEN = '/v1/verify';
  static const String SESSION_KEY = 'session_key';
}
''',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('offline: true\n');
      final context = contextFor(dir, config: config);
      final result =
          await ScanEngine(config: config, checks: <Check>[SecretsCheck()])
              .scan(context);
      expect(result.findings, isEmpty);
    });

    test('a real credential in a screaming-snake constant is still reported',
        () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml':
            'name: constants\ndependencies:\n  flutter:\n    sdk: flutter\n',
        'lib/constants.dart': '''
class Keys {
  static const String STRIPE_SECRET_KEY = 'sk_live_51H8xQ2KZvN9pQrStUvWxYzAb';
}
''',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('offline: true\n');
      final context = contextFor(dir, config: config);
      final result =
          await ScanEngine(config: config, checks: <Check>[SecretsCheck()])
              .scan(context);
      expect(result.findings, isNotEmpty);
    });
  });

  group('the hardening summary', () {
    test('names every area, detected or not', () async {
      final result = await scanNoisy();
      final areas =
          result.protectionStatus.map((status) => status.area).toSet();
      expect(
          areas,
          containsAll(<String>[
            'pinning',
            'root',
            'debugger',
            'integrity',
            'screen',
            'clipboard',
            'vpn'
          ]));
      expect(
          result.protectionStatus.every((status) => !status.detected), isTrue);
    });

    test('a hardened project shows detected for every area', () async {
      final config = Config.parse('offline: true\n');
      final context =
          ScanContext.create('test/fixtures/safe_flutter_app', config: config);
      final result = await ScanEngine(config: config).scan(context);
      final statuses = <String, bool>{
        for (final status in result.protectionStatus)
          status.area: status.detected,
      };
      expect(statuses.values.every((detected) => detected), isTrue,
          reason: '$statuses');
      expect(statuses.keys, hasLength(7));
    });
  });
}
