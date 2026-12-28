import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

/// Serves the recorded OSV bodies, so no test touches the network.
class FakeHttp extends JsonHttpClient {
  FakeHttp(this.advisoriesByPackage);

  /// Package name to the advisory ids OSV would return for it.
  final Map<String, List<String>> advisoriesByPackage;
  final List<Uri> requests = <Uri>[];

  @override
  Future<HttpResult> post(Uri uri, Object body) async {
    requests.add(uri);
    final decoded = jsonDecode(jsonEncode(body)) as Map<String, dynamic>;
    final queries = (decoded['queries'] as List).cast<Map<String, dynamic>>();
    final results = <Map<String, Object?>>[];
    for (final query in queries) {
      final name = (query['package'] as Map)['name'] as String;
      final ids = advisoriesByPackage[name] ?? const <String>[];
      results.add(<String, Object?>{
        'vulns': ids.map((id) => <String, String>{'id': id}).toList(),
      });
    }
    return HttpResult(statusCode: 200, body: jsonEncode({'results': results}));
  }

  @override
  Future<HttpResult> get(Uri uri) async {
    requests.add(uri);
    final id = uri.pathSegments.last;
    final file = File(p.join('test', 'fixtures', 'osv', '$id.json'));
    if (!file.existsSync()) {
      return const HttpResult(statusCode: 404, body: '{}');
    }
    return HttpResult(statusCode: 200, body: file.readAsStringSync());
  }

  @override
  void close() {}
}

/// A runner that answers with scripted results instead of running anything.
class FakeRunner implements ProcessRunner {
  FakeRunner({this.pubGetCode = 0, this.testCode = 0, this.testOutput = ''});

  int pubGetCode;
  int testCode;
  String testOutput;
  final List<String> commands = <String>[];

  @override
  Future<ProcResult> run(String executable, List<String> args,
      {Duration timeout = const Duration(seconds: 30)}) async {
    commands.add('$executable ${args.join(' ')}');
    final isTest = args.contains('test');
    return ProcResult(
      executable: executable,
      args: args,
      exitCode: isTest ? testCode : pubGetCode,
      stdoutBytes: utf8.encode(isTest ? testOutput : ''),
      stderr: '',
      duration: Duration.zero,
    );
  }
}

const String lockfile = '''
packages:
  dio:
    dependency: "direct main"
    description:
      name: dio
      url: "https://pub.dev"
    source: hosted
    version: "4.0.4"
  path:
    dependency: "direct main"
    description:
      name: path
      url: "https://pub.dev"
    source: hosted
    version: "1.9.1"
sdks:
  dart: ">=3.5.0 <4.0.0"
''';

const String pubspec = '''
name: sample_app
environment:
  sdk: ^3.5.0
dependencies:
  dio: ^4.0.4
  path: ^1.9.0
''';

void main() {
  group('CVSS', () {
    test('a network only impact scores 7.5', () {
      expect(
          cvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N'), 7.5);
    });

    test('a changed scope scores 6.1', () {
      expect(
          cvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
    });

    test('no impact scores zero, and a missing vector is null', () {
      expect(
          cvssBaseScore('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N'), 0.0);
      expect(cvssBaseScore(null), isNull);
      expect(cvssBaseScore('not a vector'), isNull);
    });
  });

  group('scan', () {
    test('a package with no advisories is clean and is not a finding',
        () async {
      final client =
          HttpOsvClient(http: FakeHttp(const <String, List<String>>{}));
      final report =
          await DepsScanner(client: client).scanLock(lockfile, 'pubspec.lock');

      expect(report.packages, hasLength(2));
      expect(report.clean.map((package) => package.name), contains('path'));
      expect(report.totalVulnerabilities, 0);
      expect(report.vulnerable, isEmpty);
      expect(report.reachable, isTrue);
    });

    test('a high advisory carries its class, score, fix and reference',
        () async {
      final client = HttpOsvClient(
        http: FakeHttp(const <String, List<String>>{
          'dio': <String>['GHSA-9324-jv53-9cc8'],
        }),
      );
      final report =
          await DepsScanner(client: client).scanLock(lockfile, 'pubspec.lock');
      final finding = DepsFinding(
        package: report.packages.firstWhere((package) => package.name == 'dio'),
        vulnerability: report.vulnerable.first.vulnerabilities.first,
      );

      expect(finding.vulnerability.severity, Severity.high);
      expect(finding.score, 7.5);
      expect(finding.vulnerability.cwe, 'CWE-93');
      expect(finding.vulnerability.cve, 'CVE-2021-31402');
      expect(finding.vulnerability.fixedVersion, '5.0.0');
      expect(finding.vulnerability.url, contains('GHSA-9324-jv53-9cc8'));
      expect(vulnClassId(finding.vulnerability.cwe), 'injection');
    });

    test('an unknown CWE falls back to the advisory summary', () async {
      final client = HttpOsvClient(
        http: FakeHttp(const <String, List<String>>{
          'dio': <String>['GHSA-9324-jv53-9cc8'],
        }),
      );
      final report =
          await DepsScanner(client: client).scanLock(lockfile, 'pubspec.lock');
      final vulnerability = report.vulnerable.first.vulnerabilities.first;
      final unknown = DepsVulnerability(
        id: vulnerability.id,
        severity: vulnerability.severity,
        cwe: 'CWE-9999',
        summary: 'Something nobody classified. More detail follows.',
      );
      final finding = DepsFinding(
        package: report.vulnerable.first,
        vulnerability: unknown,
      );

      expect(vulnClassId('CWE-9999'), 'other');
      final explanation = explainVulnerability(finding, L10n('en'));
      expect(explanation.problem, contains('Something nobody classified.'));
      expect(explanation.problem, isNot(contains('More detail follows')));
    });

    test('a package OSV could not answer for is never clean', () async {
      final report = await DepsScanner(client: _FailingClient())
          .scanLock(lockfile, 'pubspec.lock');

      expect(report.reachable, isFalse);
      expect(report.clean, isEmpty);
      expect(report.unreachable, hasLength(2));
      expect(report.packages.every((package) => package.error != null), isTrue);
      final json = report.toJson();
      expect(json['reachable'], isFalse);
      expect((json['summary'] as Map)['unreachable'], 2);
    });

    test('one chunk failing does not lose the answers for the others',
        () async {
      // 30 packages: the first batch of 25 fails, the second batch of 5 is
      // answered. That is the whole point of a partial client.
      final packages = <ResolvedPackage>[
        for (var index = 0; index < 30; index++)
          ResolvedPackage(
            name: 'pkg$index',
            version: '1.0.0',
            ecosystem: 'Pub',
            manager: 'pub',
            sourceFile: 'pubspec.lock',
          ),
      ];
      final client =
          HttpOsvClient(http: _PartialHttp(const <String, List<String>>{}));
      final outcome = await client.queryWithOutcome(packages);

      expect(outcome.failures, hasLength(25));
      expect(outcome.advisories, hasLength(5));
      expect(outcome.failures.keys, contains('Pub|pkg0|1.0.0'));
      expect(outcome.advisories.keys, contains('Pub|pkg29|1.0.0'));
    });
  });

  group('console', () {
    test('explains first and puts the id last', () async {
      final client = HttpOsvClient(
        http: FakeHttp(const <String, List<String>>{
          'dio': <String>['GHSA-9324-jv53-9cc8'],
        }),
      );
      final report =
          await DepsScanner(client: client).scanLock(lockfile, 'pubspec.lock');
      final out = DepsConsole(useColor: false).render(report, L10n('ar'));

      final problem = out.indexOf('المشكلة');
      final impact = out.indexOf('يعني إيه');
      final severity = out.indexOf('الخطورة');
      final fix = out.indexOf('الحل');
      final reference = out.indexOf('المرجع');
      expect(problem, greaterThan(0));
      expect(problem, lessThan(impact));
      expect(impact, lessThan(severity));
      expect(severity, lessThan(fix));
      expect(fix, lessThan(reference));
      expect(out, contains('GHSA-9324-jv53-9cc8'));
      expect(out, contains('7.5'));
      expect(out, contains('path 1.9.1'));
      expect(out, contains('مفيش عليها حاجة'));
    });
  });

  group('reports', () {
    test('the JSON has its own schema and counts', () async {
      final client = HttpOsvClient(
        http: FakeHttp(const <String, List<String>>{
          'dio': <String>['GHSA-9324-jv53-9cc8'],
        }),
      );
      final report = await DepsScanner(client: client, toolVersion: '0.4.0')
          .scanLock(lockfile, 'pubspec.lock');
      final json = report.toJson();

      expect(json['schemaVersion'], '1');
      expect(json['kind'], 'dependencies');
      expect((json['tool'] as Map)['version'], '0.4.0');
      expect((json['summary'] as Map)['packages'], 2);
      expect((json['summary'] as Map)['vulnerablePackages'], 1);
      expect((json['summary'] as Map)['high'], 1);
      final dio = (json['packages'] as List)
          .cast<Map<String, dynamic>>()
          .firstWhere((entry) => entry['name'] == 'dio');
      expect((dio['vulnerabilities'] as List).first['cvss'], 7.5);
    });

    test('Arabic is right to left and English is left to right', () async {
      final client = HttpOsvClient(
        http: FakeHttp(const <String, List<String>>{
          'dio': <String>['GHSA-9324-jv53-9cc8'],
        }),
      );
      final report =
          await DepsScanner(client: client).scanLock(lockfile, 'pubspec.lock');
      final html = DepsHtml(version: '0.4.0');

      final ar = html.render(report, L10n('ar'));
      final en = html.render(report, L10n('en'));
      expect(ar, contains('dir="rtl"'));
      expect(en, contains('dir="ltr"'));
      expect(ar, contains('المشكلة'));
      expect(en, contains('Problem'));
      expect(en, contains('7.5'));
      expect(en, contains('GHSA-9324-jv53-9cc8'));
    });
  });

  group('fix', () {
    late Directory root;

    setUp(() {
      root = Directory.systemTemp.createTempSync('secure_app_deps_');
      File(p.join(root.path, 'pubspec.yaml')).writeAsStringSync(pubspec);
      File(p.join(root.path, 'pubspec.lock')).writeAsStringSync(lockfile);
    });

    tearDown(() => root.deleteSync(recursive: true));

    test('a passing upgrade is kept and the diff is shown', () async {
      final runner = FakeRunner();
      final result = await DepsFixer(runner: runner).fix(
        rootPath: root.path,
        package: 'dio',
        resolvedVersion: '4.0.4',
        fixedVersion: '5.0.0',
      );

      expect(result.applied, isTrue);
      expect(result.major, isTrue);
      expect(result.to, '^5.0.0');
      expect(File(p.join(root.path, 'pubspec.yaml')).readAsStringSync(),
          contains('dio: ^5.0.0'));
      expect(result.diff, contains('-  dio: ^4.0.4'));
      expect(result.diff, contains('+  dio: ^5.0.0'));
      expect(runner.commands.first, 'dart pub get');
      expect(runner.commands.last, 'dart test');
    });

    test('a failing test run puts everything back', () async {
      final runner = FakeRunner(
        testCode: 1,
        testOutput: 'Expected: 2\n  Actual: 3\nSome tests failed.',
      );
      final result = await DepsFixer(runner: runner).fix(
        rootPath: root.path,
        package: 'dio',
        resolvedVersion: '4.0.4',
        fixedVersion: '5.0.0',
      );

      expect(result.applied, isFalse);
      expect(result.failureKind, DepsFixFailure.tests);
      expect(result.failure, contains('Some tests failed'));
      expect(
          File(p.join(root.path, 'pubspec.yaml')).readAsStringSync(), pubspec);
      expect(
          File(p.join(root.path, 'pubspec.lock')).readAsStringSync(), lockfile);
    });

    test('a constraint that will not resolve puts everything back', () async {
      final runner =
          FakeRunner(pubGetCode: 1, testOutput: 'version solving failed');
      final result = await DepsFixer(runner: runner).fix(
        rootPath: root.path,
        package: 'dio',
        resolvedVersion: '4.0.4',
        fixedVersion: '5.0.0',
      );

      expect(result.applied, isFalse);
      expect(result.failureKind, DepsFixFailure.resolve);
      expect(
          File(p.join(root.path, 'pubspec.yaml')).readAsStringSync(), pubspec);
      expect(runner.commands, <String>['dart pub get']);
    });

    test('a transitive package is reported, never edited', () async {
      final runner = FakeRunner();
      final result = await DepsFixer(runner: runner).fix(
        rootPath: root.path,
        package: 'http',
        resolvedVersion: '0.13.2',
        fixedVersion: '0.13.3',
      );

      expect(result.applied, isFalse);
      expect(result.isTransitive, isTrue);
      expect(runner.commands, isEmpty);
      expect(
          File(p.join(root.path, 'pubspec.yaml')).readAsStringSync(), pubspec);
    });

    test('a dry run shows the change and writes nothing', () async {
      final runner = FakeRunner();
      final result = await DepsFixer(runner: runner).fix(
        rootPath: root.path,
        package: 'dio',
        resolvedVersion: '4.0.4',
        fixedVersion: '5.0.0',
        dryRun: true,
      );

      expect(result.applied, isFalse);
      expect(result.diff, contains('+  dio: ^5.0.0'));
      expect(runner.commands, isEmpty);
      expect(
          File(p.join(root.path, 'pubspec.yaml')).readAsStringSync(), pubspec);
    });
  });
  group('counts read correctly in both languages', () {
    DepsPackage package(String name,
            {List<DepsVulnerability> vulnerabilities =
                const <DepsVulnerability>[]}) =>
        DepsPackage(
            name: name, version: '1.0.0', vulnerabilities: vulnerabilities);

    DepsVulnerability advisory(Severity severity) => DepsVulnerability(
          id: 'GHSA-test',
          severity: severity,
          cwe: 'CWE-93',
          fixedVersion: '2.0.0',
        );

    DepsReport reportOf(List<DepsPackage> packages) => DepsReport(
          rootPath: '.',
          lockPath: 'pubspec.lock',
          generatedAt: DateTime(2026, 12, 27),
          packages: packages,
          reachable: true,
        );

    String render(DepsReport report, String language) =>
        DepsConsole(useColor: false).render(report, L10n(language));

    test('zero problems reads as none, not as zero of something', () {
      final report = reportOf(<DepsPackage>[package('path')]);
      final en = render(report, 'en');
      final ar = render(report, 'ar');

      expect(en, contains('no problems found'));
      expect(ar, contains('مفيش مشاكل'));
      expect(en, isNot(contains('0 problems')));
      expect(ar, isNot(contains('0 مشاكل')));
      expect(en, contains('nothing known against this package.'));
      expect(ar, contains('مفيش أي ثغرة معروفة في الباكدج دي.'));
    });

    test('one problem uses the singular in both languages', () {
      final report = reportOf(<DepsPackage>[
        package('dio',
            vulnerabilities: <DepsVulnerability>[advisory(Severity.high)]),
      ]);
      final en = render(report, 'en');
      final ar = render(report, 'ar');

      expect(en, contains('one problem in one package'));
      expect(ar, contains('مشكلة واحدة في باكدج واحد'));
      expect(en, contains('one high advisory: fix it before release.'));
      expect(ar, contains('ثغرة عالية واحدة، بتتصلح قبل الـrelease.'));
      expect(en, isNot(contains('1 problems')));
    });

    test('two advisories in one package keeps the package singular', () {
      final report = reportOf(<DepsPackage>[
        package('dio', vulnerabilities: <DepsVulnerability>[
          advisory(Severity.high),
          advisory(Severity.high),
        ]),
      ]);
      final en = render(report, 'en');
      final ar = render(report, 'ar');

      expect(en, contains('2 problems in one package'));
      expect(ar, contains('2 مشاكل في باكدج واحد'));
      expect(en, contains('2 high advisories: fix them before release.'));
      expect(en, isNot(contains('1 packages')));
    });

    test('two packages use the plural', () {
      final report = reportOf(<DepsPackage>[
        package('dio',
            vulnerabilities: <DepsVulnerability>[advisory(Severity.high)]),
        package('http',
            vulnerabilities: <DepsVulnerability>[advisory(Severity.medium)]),
      ]);
      final en = render(report, 'en');
      final ar = render(report, 'ar');

      expect(en, contains('2 problems in 2 packages'));
      expect(ar, contains('2 مشاكل في 2 باكدج'));
      expect(en, contains('one high advisory: fix it before release.'));
    });
  });

  group('vulnerability classes', () {
    test('a signature advisory is not described as a TLS problem', () {
      expect(vulnClassId('CWE-347'), 'signature');
      expect(vulnClassId('CWE-345'), 'signature');
      final finding = DepsFinding(
        package: const DepsPackage(name: 'jose', version: '0.3.0'),
        vulnerability: const DepsVulnerability(
          id: 'GHSA-vm9r-h74p-hg97',
          severity: Severity.high,
          cwe: 'CWE-347',
        ),
      );
      final en = explainVulnerability(finding, L10n('en'));
      final ar = explainVulnerability(finding, L10n('ar'));
      expect(en.problem, contains('signature'));
      expect(en.problem, isNot(contains('TLS')));
      expect(ar.problem, contains('توقيع'));
      expect(ar.problem, isNot(contains('TLS')));
    });

    test('a hard coded credential is a credential, not an auth bypass', () {
      expect(vulnClassId('CWE-798'), 'credentials');
      expect(vulnClassId('CWE-295'), 'tls');
      expect(vulnClassId('CWE-190'), 'memory');
    });
  });
}

/// A client whose every answer is a network failure.
class _FailingClient implements PartialOsvClient {
  @override
  Future<OsvQueryOutcome> queryWithOutcome(
      List<ResolvedPackage> packages) async {
    return OsvQueryOutcome(
      advisories: const <String, List<OsvVulnerability>>{},
      failures: <String, String>{
        for (final package in packages) package.key: 'cannot reach api.osv.dev',
      },
    );
  }

  @override
  Future<Map<String, List<OsvVulnerability>>> queryBatch(
          List<ResolvedPackage> packages) async =>
      throw NetworkException('cannot reach api.osv.dev');

  @override
  void close() {}
}

/// Fails the first query in a batch and answers the rest.
class _PartialHttp extends FakeHttp {
  _PartialHttp(super.advisories);

  var _failed = false;

  @override
  Future<HttpResult> post(Uri uri, Object body) async {
    final decoded = jsonDecode(jsonEncode(body)) as Map<String, dynamic>;
    final queries = (decoded['queries'] as List).cast<Map<String, dynamic>>();
    final results = <Map<String, Object?>>[];
    if (!_failed) {
      _failed = true;
      return const HttpResult(statusCode: 503, body: 'unavailable');
    }
    for (var index = 0; index < queries.length; index++) {
      results.add(<String, Object?>{'vulns': const <Object>[]});
    }
    return HttpResult(statusCode: 200, body: jsonEncode({'results': results}));
  }
}
