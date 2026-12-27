import 'dart:convert';

import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

ScanResult buildResult({
  List<Finding>? findings,
  List<MutedFinding> muted = const <MutedFinding>[],
  List<SkippedCheck> skipped = const <SkippedCheck>[],
  Severity? failOn = Severity.high,
}) {
  final now = DateTime(2026, 12, 25, 21, 30);
  return ScanResult(
    rootPath: '/tmp/demo',
    languageCode: 'en',
    findings:
        findings ?? <Finding>[sampleFinding(evidence: 'AKIA********3TUV')],
    muted: muted,
    skipped: skipped,
    checksRun: const <String>['SA-SECRET'],
    startedAt: now,
    finishedAt: now,
    failOn: failOn,
    projectTypeKey: 'project.type.flutter',
    projectEvidence: 'pubspec.yaml with a Flutter dependency',
  );
}

void main() {
  group('notes are not problems', () {
    Finding note() => Finding(
          checkId: 'SA-PIN',
          ruleId: 'SA-PIN-NOT_CHECKED',
          messageKey: 'PIN.NOT_CHECKED',
          severity: Severity.info,
          masvs: 'MASVS-NETWORK-2',
          file: 'lib/api.dart',
          line: 8,
          evidence: 'the pin value is resolved at runtime; pass --pin host=HEX',
        );

    test('the headline total counts problems only', () {
      final result =
          buildResult(findings: <Finding>[sampleFinding(), note(), note()]);
      expect(result.total, 1);
      expect(result.notes, hasLength(2));
      expect(result.problems, hasLength(1));
    });

    test('the console puts notes under their own heading', () {
      final output = ConsoleReporter(useColor: false).render(
          buildResult(findings: <Finding>[sampleFinding(), note()]),
          L10n('en'));
      expect(output, contains('Findings: 1'));
      expect(output, contains('Notes (not problems) (1)'));
      expect(output, contains('Notes: 1'));
      expect(output, contains('pass --pin host=HEX'));
    });

    test('the JSON report keeps them apart', () {
      final map = jsonDecode(
        JsonReporter().render(
            buildResult(findings: <Finding>[sampleFinding(), note()]),
            L10n('en')),
      ) as Map<String, dynamic>;
      expect(map['summary']['total'], 1);
      expect(map['summary']['notes'], 1);
      expect((map['findings'] as List), hasLength(1));
      expect((map['notes'] as List), hasLength(1));
    });
  });

  group('JSON report', () {
    test('carries the documented fields', () {
      final json = JsonReporter().render(buildResult(), L10n('en'));
      final map = jsonDecode(json) as Map<String, dynamic>;
      expect(map['schemaVersion'], '1');
      expect(map['tool'],
          <String, dynamic>{'name': 'secure_app', 'version': '0.1.0'});
      expect(map['root'], '/tmp/demo');
      expect(map['language'], 'en');
      expect(map['project']['type'], 'flutter');
      expect(map['summary']['total'], 1);
      expect(map['summary']['failed'], isTrue);
      expect(map['summary']['exitCode'], 1);
      expect(map['summary']['failOn'], 'high');
      final finding = (map['findings'] as List).single as Map<String, dynamic>;
      expect(finding['rule'], 'SA-SECRET-TEST');
      expect(finding['severity'], 'high');
      expect(finding['masvs'], 'MASVS-STORAGE-1');
      expect(finding['file'], 'lib/main.dart');
      expect(finding['line'], 3);
      expect(finding['message'], isNotEmpty);
      expect(finding['why'], isNotEmpty);
      expect(finding['fix'], isNotEmpty);
    });

    test('localizes the message text', () {
      final en = jsonDecode(JsonReporter().render(buildResult(), L10n('en')))
          as Map<String, dynamic>;
      final ar = jsonDecode(JsonReporter().render(buildResult(), L10n('ar')))
          as Map<String, dynamic>;
      expect((en['findings'] as List).first['message'],
          isNot((ar['findings'] as List).first['message']));
      expect(ar['language'], 'ar');
    });

    test('includes muted findings and skipped checks', () {
      final result = buildResult(
        muted: <MutedFinding>[
          MutedFinding(
              finding: sampleFinding(ruleId: 'SA-MUTED'),
              until: DateTime(2027, 1, 1),
              reason: 'later'),
        ],
        skipped: <SkippedCheck>[
          const SkippedCheck(checkId: 'SA-DEPS', reasonKey: 'skip.offline'),
        ],
      );
      final map = jsonDecode(JsonReporter().render(result, L10n('en')))
          as Map<String, dynamic>;
      expect(map['summary']['muted'], 1);
      expect(map['muted'], hasLength(1));
      expect(map['muted'].first['until'], '2027-01-01');
      expect(map['skipped'].first['reason'], contains('offline'));
    });
  });

  group('HTML report', () {
    test('is bilingual with a language toggle', () {
      final html = HtmlReporter().render(buildResult(), L10n('en'));
      expect(html, contains('data-set-lang="en"'));
      expect(html, contains('data-set-lang="ar"'));
      expect(html, contains('class="lang lang-en"'));
      expect(html, contains('class="lang lang-ar"'));
      expect(html, contains('lang="ar"'));
      expect(html, contains('dir="rtl"'));
      expect(html, contains('data-lang'));
      expect(html, contains('MASVS-STORAGE-1'));
    });

    test('shows both the English and the Arabic text of a finding', () {
      final html = HtmlReporter().render(buildResult(), L10n('en'));
      expect(html, contains('Hardcoded AWS access key id'));
      expect(html, contains('AWS access key مكتوب في الكود'));
    });

    test('escapes code and paths so nothing executes', () {
      final result = buildResult(
        findings: <Finding>[
          sampleFinding(
              file: '<img src=x onerror=alert(1)>.dart',
              evidence: '<script>alert(1)</script>'),
        ],
      );
      final html = HtmlReporter().render(result, L10n('en'));
      expect(html, isNot(contains('<script>alert(1)')));
      expect(html, contains('&lt;script&gt;alert(1)'));
      expect(html, isNot(contains('<img src=x')));
      expect(html, contains('&lt;img src=x'));
    });

    test('is standalone: no external assets', () {
      final html = HtmlReporter().render(buildResult(), L10n('en'));
      expect(html, isNot(contains('src="http')));
      expect(html, isNot(contains('href="http')));
      expect(html, contains('<style>'));
    });

    test('renders a clean scan without findings', () {
      final html =
          HtmlReporter().render(buildResult(findings: <Finding>[]), L10n('en'));
      expect(
          html, contains('No findings at or above the configured severity.'));
    });
  });

  group('Console report', () {
    test('prints a table with the severity and the location', () {
      final output = ConsoleReporter(useColor: false, width: 140)
          .render(buildResult(), L10n('en'));
      expect(output, contains('SEVERITY'));
      expect(output, contains('HIGH'));
      expect(output, contains('lib/main.dart:3'));
      expect(output, contains('SA-SECRET'));
      expect(output, contains('Findings: 1'));
      expect(output, contains('FAIL'));
    });

    test('prints Arabic labels when the language is Arabic', () {
      final output = ConsoleReporter(useColor: false, width: 140)
          .render(buildResult(), L10n('ar'));
      expect(output, contains('الخطورة'));
      expect(output, contains('فاشل'));
    });

    test('adds no ANSI escapes when color is off', () {
      final output = ConsoleReporter(useColor: false, width: 140)
          .render(buildResult(), L10n('en'));
      expect(output, isNot(contains('\u001b[')));
    });

    test('adds ANSI escapes when color is on', () {
      final output = ConsoleReporter(useColor: true, width: 140)
          .render(buildResult(), L10n('en'));
      expect(output, contains('\u001b['));
    });

    test('says PASS when nothing reaches the threshold', () {
      final output = ConsoleReporter(useColor: false, width: 140)
          .render(buildResult(findings: <Finding>[]), L10n('en'));
      expect(output, contains('PASS'));
      expect(output, contains('No findings'));
    });
  });
}
