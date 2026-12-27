import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

Future<List<Finding>> scan(String code, {Config? config}) async {
  final dir = createProject(<String, String>{'lib/api.dart': code});
  addTearDown(() => dir.deleteSync(recursive: true));
  return DataExposureCheck().run(contextFor(dir, config: config));
}

void main() {
  group('URL sinks', () {
    test('flags a token in a query string', () async {
      final findings = await scan(
          "final uri = Uri.parse('https://api.test/orders?access_token=\$token');\n");
      final finding = findings.firstWhere((f) => f.ruleId == 'SA-DATA-URL');
      expect(finding.params['field'], 'access_token');
      expect(finding.params['classId'], 'token');
      expect(finding.masvs, 'MASVS-NETWORK-1');
      expect(finding.severity, Severity.high);
    });

    test('flags a user id in a path segment', () async {
      final findings = await scan(
        "final uri = Uri.parse('\$baseUrl/v1/users/\$userId/orders');\n",
      );
      expect(findings.map((f) => f.ruleId), contains('SA-DATA-URL'));
      expect(
          findings
              .firstWhere((f) => f.ruleId == 'SA-DATA-URL')
              .params['classId'],
          'user_id');
    });

    test('flags a password sent as a GET parameter', () async {
      final findings = await scan(
          "final uri = Uri.parse('https://api.test/login?password=\$pwd');\n");
      final finding = findings.firstWhere((f) => f.ruleId == 'SA-DATA-URL');
      expect(finding.params['classId'], 'password');
    });

    test('flags a card number that passes the Luhn check', () async {
      final findings = await scan(
          "final uri = Uri.parse('https://pay.test/c?card_number=4111111111111111');\n");
      expect(findings.map((f) => f.params['classId']), contains('card_pan'));
    });

    test('does not flag unnamed digits that fail the Luhn check', () async {
      final findings = await scan(
          "final uri = Uri.parse('https://pay.test/c?c=1234567890123456');\n");
      expect(findings.where((f) => f.params['classId'] == 'card_pan'), isEmpty);
    });

    test('flags unnamed digits that pass the Luhn check', () async {
      final findings = await scan(
          "final uri = Uri.parse('https://pay.test/c?c=4111111111111111');\n");
      expect(findings.map((f) => f.params['classId']), contains('card_pan'));
    });

    test('a POST body is not treated as a URL parameter', () async {
      final findings = await scan(
        "final r = await http.post(uri, body: {'amount': total, 'currency': 'EGP'});\n",
      );
      expect(findings.where((f) => f.ruleId == 'SA-DATA-URL'), isEmpty);
    });
  });

  group('logging and analytics', () {
    test('flags a token written to a log', () async {
      final findings = await scan("print('session: \$accessToken');\n");
      final finding = findings.firstWhere((f) => f.ruleId == 'SA-DATA-LOG');
      expect(finding.params['call'], 'print');
      expect(finding.masvs, 'MASVS-STORAGE-2');
    });

    test('flags debugPrint of an authorization header', () async {
      final findings =
          await scan("debugPrint('Authorization: Bearer \$token');\n");
      expect(findings.map((f) => f.ruleId), contains('SA-DATA-LOG'));
    });

    test('flags payload logging in a file that does HTTP', () async {
      final findings = await scan(
        "final r = await http.get(uri);\nprint('response headers: \${r.headers}');\n",
      );
      expect(findings.map((f) => f.ruleId), contains('SA-DATA-LOG_PAYLOAD'));
    });

    test('flags an email sent to analytics', () async {
      final findings = await scan(
        "await FirebaseAnalytics.instance.logEvent(name: 'x', parameters: {'email': userEmail});\n",
      );
      final finding =
          findings.firstWhere((f) => f.ruleId == 'SA-DATA-ANALYTICS');
      expect(finding.params['classId'], 'email');
      expect(finding.masvs, 'MASVS-PRIVACY-1');
    });

    test('flags a national id in a crash report', () async {
      final findings = await scan(
        "FirebaseCrashlytics.instance.recordError(error, stack, information: ['national_id', nid]);\n",
      );
      expect(findings.map((f) => f.ruleId), contains('SA-DATA-ANALYTICS'));
    });
  });

  group('cleartext', () {
    test('flags an http endpoint on its own at medium', () async {
      final findings = await scan("const base = 'http://api.test/v1';\n");
      final finding =
          findings.firstWhere((f) => f.ruleId == 'SA-DATA-CLEARTEXT-ENDPOINT');
      expect(finding.severity, Severity.medium);
      expect(finding.params['url'], contains('http://api.test'));
    });

    test('raises severity when a sensitive field travels with it', () async {
      final findings = await scan(
        "final uri = Uri.parse('http://api.test/orders?access_token=\$token');\n",
      );
      expect(findings.map((f) => f.ruleId), contains('SA-DATA-CLEARTEXT'));
      expect(
          findings.firstWhere((f) => f.ruleId == 'SA-DATA-CLEARTEXT').severity,
          Severity.high);
    });

    test('an https endpoint is not a cleartext finding', () async {
      final findings = await scan("const base = 'https://api.test/v1';\n");
      expect(findings.where((f) => f.ruleId.startsWith('SA-DATA-CLEARTEXT')),
          isEmpty);
    });
  });

  group('local storage', () {
    test('flags an identity field written to SharedPreferences', () async {
      final findings = await scan(
        "final prefs = await SharedPreferences.getInstance();\nawait prefs.setString('national_id', value);\n",
      );
      final finding =
          findings.firstWhere((f) => f.ruleId == 'SA-DATA-LOCAL_STORAGE');
      expect(finding.params['classId'], 'national_id');
      expect(finding.params['store'], 'SharedPreferences');
      expect(finding.masvs, 'MASVS-STORAGE-1');
    });

    test('leaves credentials in SharedPreferences to the storage check',
        () async {
      final findings = await scan(
        "final prefs = await SharedPreferences.getInstance();\nawait prefs.setString('auth_token', token);\n",
      );
      expect(
          findings.where((f) => f.ruleId == 'SA-DATA-LOCAL_STORAGE'), isEmpty);
    });
  });

  group('configuration', () {
    test('picks up a team defined data class', () async {
      final config = Config.parse('''
data_classes:
  add:
    - id: customer_ref
      category: identity
      names: [customer_ref, custRef]
''');
      final findings =
          await scan("print('customer_ref: \$custRef');\n", config: config);
      expect(
          findings
              .firstWhere((f) => f.ruleId == 'SA-DATA-LOG')
              .params['classId'],
          'customer_ref');
    });

    test('a disabled data class stops reporting', () async {
      final config = Config.parse('data_classes:\n  disable:\n    - email\n');
      final findings = await scan(
        "await FirebaseAnalytics.instance.logEvent(name: 'x', parameters: {'email': userEmail});\n",
        config: config,
      );
      expect(findings, isEmpty);
    });

    test('a regex defined data class matches a value', () async {
      final config = Config.parse('''
data_classes:
  add:
    - id: customer_ref
      category: identity
      names: [customer_ref]
      value_regex: 'CUST-[0-9]{8}'
''');
      final findings =
          await scan("print('id: CUST-12345678');\n", config: config);
      expect(
          findings.map((f) => f.params['classId']), contains('customer_ref'));
    });
  });

  test('clean code produces no findings', () async {
    final findings = await scan('''
Future<void> load() async {
  final response = await http.get(Uri.parse('https://api.test/v1/orders'), headers: authHeaders);
  if (response.statusCode != 200) {
    throw StateError('failed');
  }
}
''');
    expect(findings, isEmpty);
  });
}
