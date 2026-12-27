import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const String pubspec = '''
name: demo
dependencies:
  http: 0.13.0
  pedantic: 1.11.1
''';

const String lock = '''
packages:
  http:
    dependency: "direct main"
    description:
      name: http
      url: "https://pub.dev"
    source: hosted
    version: "0.13.0"
  pedantic:
    dependency: "direct dev"
    description:
      name: pedantic
      url: "https://pub.dev"
    source: hosted
    version: "1.11.1"
''';

void main() {
  test('reports an advisory with its fix guidance', () async {
    final dir = createProject(
        <String, String>{'pubspec.yaml': pubspec, 'pubspec.lock': lock});
    addTearDown(() => dir.deleteSync(recursive: true));
    final osv = FakeOsvClient(<String, List<OsvVulnerability>>{
      'Pub|http|0.13.0': <OsvVulnerability>[
        const OsvVulnerability(
          id: 'GHSA-4rgh-jx4f-qfcq',
          severity: Severity.medium,
          aliases: <String>['CVE-2020-35669'],
          fixedVersions: <String>['0.13.3'],
          summary: 'header injection',
        ),
      ],
    });
    final findings = await DependencyCheck().run(contextFor(dir, osv: osv));
    final finding = findings
        .firstWhere((finding) => finding.ruleId == 'SA-DEPS-VULNERABLE');
    expect(finding.params['package'], 'http');
    expect(finding.params['vulnId'], 'GHSA-4rgh-jx4f-qfcq');
    expect(finding.params['fixed'], '0.13.3');
    expect(finding.params['aliases'], contains('CVE-2020-35669'));
    expect(finding.severity, Severity.medium);
    expect(finding.masvs, 'MASVS-CODE-3');
    expect(osv.calls, 1);
  });

  test('reports a package with no release for 24 months or more', () async {
    final dir = createProject(
        <String, String>{'pubspec.yaml': pubspec, 'pubspec.lock': lock});
    addTearDown(() => dir.deleteSync(recursive: true));
    final releases = FakeReleaseClient(<String, DateTime>{
      'pedantic': DateTime(2021, 2, 1),
      'http': DateTime(2026, 10, 1),
    });
    final findings = await DependencyCheck().run(
      contextFor(dir, osv: FakeOsvClient(), releases: releases),
    );
    final stale =
        findings.where((finding) => finding.ruleId == 'SA-DEPS-STALE').toList();
    expect(stale, hasLength(1));
    expect(stale.single.params['package'], 'pedantic');
    expect(int.parse(stale.single.params['months']!), greaterThanOrEqualTo(24));
  });

  test('a recently released package is not stale', () async {
    final dir = createProject(
        <String, String>{'pubspec.yaml': pubspec, 'pubspec.lock': lock});
    addTearDown(() => dir.deleteSync(recursive: true));
    final releases =
        FakeReleaseClient(<String, DateTime>{'pedantic': DateTime(2026, 6, 1)});
    final findings = await DependencyCheck().run(
      contextFor(dir, osv: FakeOsvClient(), releases: releases),
    );
    expect(findings.where((finding) => finding.ruleId == 'SA-DEPS-STALE'),
        isEmpty);
  });

  test('offline mode skips the lookup and says so', () async {
    final dir = createProject(
        <String, String>{'pubspec.yaml': pubspec, 'pubspec.lock': lock});
    addTearDown(() => dir.deleteSync(recursive: true));
    final context = contextFor(dir);
    final findings = await DependencyCheck().run(context);
    expect(findings, isEmpty);
    expect(context.skipped.single.reasonKey, 'skip.offline');
  });

  test('no lockfile at all is reported', () async {
    final dir = createProject(<String, String>{'pubspec.yaml': pubspec});
    addTearDown(() => dir.deleteSync(recursive: true));
    final context = contextFor(dir, osv: FakeOsvClient());
    final findings = await DependencyCheck().run(context);
    expect(findings, isEmpty);
    expect(context.skipped.single.reasonKey, 'skip.noLockfile');
  });

  test('CocoaPods pods are reported as unverified, not clean', () async {
    final dir = createProject(<String, String>{
      'ios/Podfile.lock':
          'PODS:\n  - Firebase/Core (10.0.0)\n  - AFNetworking (4.0.1)\n',
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings =
        await DependencyCheck().run(contextFor(dir, osv: FakeOsvClient()));
    final info = findings
        .firstWhere((finding) => finding.ruleId == 'SA-DEPS-NO_OSV_ECOSYSTEM');
    expect(info.params['ecosystem'], 'CocoaPods');
    expect(info.params['count'], '2');
    expect(info.severity, Severity.info);
  });

  test('an OSV outage is reported as a skipped check', () async {
    final dir = createProject(
        <String, String>{'pubspec.yaml': pubspec, 'pubspec.lock': lock});
    addTearDown(() => dir.deleteSync(recursive: true));
    final context = contextFor(dir, osv: _FailingOsvClient());
    final findings = await DependencyCheck().run(context);
    expect(findings, isEmpty);
    expect(context.skipped.single.reasonKey, 'skip.osvUnreachable');
  });
}

class _FailingOsvClient implements OsvClient {
  @override
  Future<Map<String, List<OsvVulnerability>>> queryBatch(
      List<ResolvedPackage> packages) async {
    throw NetworkException('connection refused');
  }

  @override
  void close() {}
}
