import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:secure_app/secure_app.dart';

/// Writes a throwaway project to a temp directory.
Directory createProject(Map<String, String> files) {
  final dir = Directory.systemTemp.createTempSync('secure_app_test_');
  files.forEach((path, content) {
    final file = File(p.join(dir.path, path));
    file.parent.createSync(recursive: true);
    file.writeAsStringSync(content);
  });
  return dir;
}

ScanContext contextFor(
  Directory dir, {
  Config? config,
  ProjectType? type,
  OsvClient? osv,
  ReleaseClient? releases,
  DateTime? now,
}) =>
    ScanContext.create(
      dir.path,
      config: config ?? Config.defaults(),
      forcedType: type ?? ProjectType.flutter,
      osv: osv,
      releases: releases,
      now: now ?? DateTime(2026, 12, 25, 12),
    );

/// OSV client that returns fixed advisories without touching the network.
class FakeOsvClient implements OsvClient {
  FakeOsvClient([this.advisories = const <String, List<OsvVulnerability>>{}]);

  final Map<String, List<OsvVulnerability>> advisories;
  int calls = 0;
  bool closed = false;

  /// Every package name this client was asked about, so a test can prove that
  /// an SDK or path dependency was never queried.
  final List<String> queriedNames = <String>[];

  @override
  Future<Map<String, List<OsvVulnerability>>> queryBatch(
      List<ResolvedPackage> packages) async {
    calls++;
    queriedNames.addAll(packages.map((package) => package.name));
    final result = <String, List<OsvVulnerability>>{};
    for (final package in packages) {
      final found = advisories[package.key];
      if (found != null) result[package.key] = found;
    }
    return result;
  }

  @override
  void close() => closed = true;
}

/// Release client with a fixed publication date per package.
class FakeReleaseClient implements ReleaseClient {
  FakeReleaseClient([this.published = const <String, DateTime>{}]);

  final Map<String, DateTime> published;
  bool closed = false;

  /// Every name this client was asked about.
  final List<String> requested = <String>[];

  @override
  Future<DateTime?> latestRelease(String name, String ecosystem) async {
    requested.add(name);
    return published[name];
  }

  @override
  void close() => closed = true;
}

/// A check that returns whatever it was given, for engine tests.
class FakeCheck extends Check {
  FakeCheck(this.id, this.findings,
      {this.supported = const <ProjectType>{ProjectType.flutter}});

  @override
  final String id;

  final List<Finding> findings;
  final Set<ProjectType> supported;

  @override
  List<String> get ruleIds =>
      findings.map((finding) => finding.ruleId).toSet().toList();

  @override
  Set<ProjectType> get supportedTypes => supported;

  @override
  Future<List<Finding>> run(ScanContext context) async => findings;
}

Finding sampleFinding({
  String ruleId = 'SA-SECRET-TEST',
  Severity severity = Severity.high,
  String? file = 'lib/main.dart',
  int? line = 3,
  Map<String, String> params = const <String, String>{},
  String? evidence,
}) =>
    Finding(
      checkId: 'SA-SECRET',
      ruleId: ruleId,
      messageKey: 'SECRET.AWS_ACCESS_KEY',
      severity: severity,
      masvs: 'MASVS-STORAGE-1',
      file: file,
      line: line,
      params: params,
      evidence: evidence,
    );
