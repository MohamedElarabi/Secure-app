import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

Future<List<Finding>> scanFiles(Map<String, String> files,
    {Config? config}) async {
  final dir = createProject(files);
  addTearDown(() => dir.deleteSync(recursive: true));
  return SecretsCheck().run(contextFor(dir, config: config));
}

void main() {
  group('SecretsCheck patterns', () {
    test('finds an AWS access key id', () async {
      final findings = await scanFiles(<String, String>{
        'lib/config.dart': "const key = 'AKIAZ7Q2XK4M9PLR3TUV';\n",
      });
      expect(findings, hasLength(1));
      expect(findings.single.ruleId, 'SA-SECRET-AWS_ACCESS_KEY');
      expect(findings.single.severity, Severity.critical);
      expect(findings.single.line, 1);
      expect(findings.single.masvs, 'MASVS-STORAGE-1');
    });

    test('finds a Google API key', () async {
      final findings = await scanFiles(<String, String>{
        'lib/config.dart':
            "const k = 'AIzaSyB9xQ2mK7pLr4TvW8nZc3FdGh1Jk6MnO0a';\n",
      });
      expect(findings.map((finding) => finding.ruleId),
          contains('SA-SECRET-GOOGLE_API_KEY'));
    });

    test('finds a private key header', () async {
      final findings = await scanFiles(<String, String>{
        'lib/keys.dart':
            'const pem = """\n-----BEGIN RSA PRIVATE KEY-----\nMIIEow==\n-----END RSA PRIVATE KEY-----\n""";\n',
      });
      expect(findings.single.ruleId, 'SA-SECRET-PRIVATE_KEY');
      expect(findings.single.line, 2);
    });

    test('finds a generic assignment and keeps the field name', () async {
      final findings = await scanFiles(<String, String>{
        'lib/config.dart': "const dbPassword = 'Sup3rS3cretPassw0rdForDemo';\n",
      });
      expect(findings.single.ruleId, 'SA-SECRET-GENERIC_ASSIGNMENT');
      expect(findings.single.params['name'], 'dbPassword');
    });

    test('finds a JWT', () async {
      final findings = await scanFiles(<String, String>{
        'lib/api.dart':
            "const t = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.4mZ8kQ2pLr7TvW1nBc5FgH8jK3NsXe6Yd9Aa2';\n",
      });
      expect(
          findings.map((finding) => finding.ruleId), contains('SA-SECRET-JWT'));
    });

    test('never prints the secret in full', () async {
      final findings = await scanFiles(<String, String>{
        'lib/config.dart': "const key = 'AKIAZ7Q2XK4M9PLR3TUV';\n",
      });
      expect(findings.single.evidence, isNot(contains('AKIAZ7Q2XK4M9PLR3TUV')));
      expect(findings.single.evidence, contains('*'));
    });
  });

  group('SecretsCheck noise control', () {
    test('ignores placeholders', () async {
      final findings = await scanFiles(<String, String>{
        'lib/config.dart':
            "const apiKey = 'your_api_key_here';\nconst k2 = 'AKIAIOSFODNN7EXAMPLE';\n",
      });
      expect(findings, isEmpty);
    });

    test('ignores allowlisted values', () async {
      final findings = await scanFiles(
        <String, String>{
          'lib/config.dart': "const key = 'AKIAZ7Q2XK4M9PLR3TUV';\n"
        },
        config: Config.parse('allowlist:\n  - AKIAZ7Q2XK4M9PLR3TUV\n'),
      );
      expect(findings, isEmpty);
    });

    test('ignores URLs, paths and hex hashes for the entropy rule', () async {
      final findings = await scanFiles(<String, String>{
        'lib/strings.dart':
            "const a = 'https://cdn.example.test/assets/images/logo_v2.png';\n"
                "const b = 'd41d8cd98f00b204e9800998ecf8427e12ab34cd';\n",
      });
      expect(
          findings
              .where((finding) => finding.ruleId == 'SA-SECRET-HIGH_ENTROPY'),
          isEmpty);
    });

    test('flags a high entropy string that no named rule claims', () async {
      final findings = await scanFiles(<String, String>{
        'lib/seed.dart':
            "const seed = 'q8Zr2LmX7pQ4vT9wY3nB6kJ1hG5sD0fA8cE2uR7iO3bN';\n",
      });
      expect(findings.single.ruleId, 'SA-SECRET-HIGH_ENTROPY');
      expect(findings.single.severity, Severity.medium);
      expect(findings.single.params['length'], '44');
    });

    test('does not rescan lockfiles or generated service files', () async {
      final findings = await scanFiles(<String, String>{
        'pubspec.lock': 'packages:\n  http:\n    version: "0.13.0"\n',
        'android/app/google-services.json':
            '{"client":[{"api_key":[{"current_key":"AIzaSyB9xQ2mK7pLr4TvW8nZc3FdGh1Jk6MnO0a"}]}]}',
      });
      expect(findings, isEmpty);
    });

    test('scans asset files as well as source', () async {
      final findings = await scanFiles(<String, String>{
        'assets/config.json':
            '{"api_key":"q8Zr2LmX7pQ4vT9wY3nB6kJ1hG5sD0fA8cE2uR7iO3bN"}\n',
      });
      expect(findings, isNotEmpty);
    });
  });

  test('entropy maths matches the definition', () {
    expect(shannonEntropy('aaaa'), 0);
    expect(shannonEntropy('ab'), closeTo(1, 0.0001));
    expect(looksHighEntropy('short'), isFalse);
    expect(maskSecret('AKIAZ7Q2XK4M9PLR3TUV'), 'AKIA********3TUV');
  });
}
