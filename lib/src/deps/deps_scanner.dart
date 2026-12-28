import 'dart:io';

import 'package:path/path.dart' as p;

import '../models/lockfile.dart';
import '../net/http_client.dart';
import '../net/osv_client.dart';
import 'deps_report.dart';

/// Reads a project's resolved packages and asks OSV what is known about them.
///
/// The client is injected, so the whole flow runs in a test with fixture
/// responses and no network.
class DepsScanner {
  DepsScanner({required this.client, this.toolVersion = ''});

  final OsvClient client;
  final String toolVersion;

  /// Scans the project at [rootPath]. Returns an empty report when the project
  /// has no `pubspec.lock`: there is nothing resolved to check.
  Future<DepsReport> scanDirectory(String rootPath,
      {String? lockPath, DateTime? now}) async {
    final at = now ?? DateTime.now();
    final file = File(lockPath ?? p.join(rootPath, 'pubspec.lock'));
    if (!file.existsSync()) {
      return DepsReport.empty(rootPath, toolVersion: toolVersion, at: at);
    }
    String text;
    try {
      text = file.readAsStringSync();
    } on FileSystemException {
      return DepsReport.empty(rootPath, toolVersion: toolVersion, at: at);
    }
    final relative =
        p.relative(file.path, from: rootPath).replaceAll('\\', '/');
    return scanLock(text, relative, rootPath: rootPath, now: at);
  }

  /// Scans lockfile text that is already in hand.
  Future<DepsReport> scanLock(String lockText, String lockPath,
      {String rootPath = '', DateTime? now}) async {
    final at = now ?? DateTime.now();
    final resolved = LockfileParser.pubspecLock(lockText, lockPath);
    if (resolved.isEmpty) {
      return DepsReport(
        rootPath: rootPath,
        lockPath: lockPath,
        generatedAt: at,
        packages: const <DepsPackage>[],
        reachable: true,
        toolVersion: toolVersion,
      );
    }

    Map<String, List<OsvVulnerability>> advisories = const {};
    Map<String, String> failures = const {};
    var reachable = true;

    final client = this.client;
    if (client is PartialOsvClient) {
      final outcome = await client.queryWithOutcome(resolved);
      advisories = outcome.advisories;
      failures = outcome.failures;
      reachable = outcome.advisories.isNotEmpty ||
          outcome.failures.length < resolved.length;
    } else {
      try {
        advisories = await client.queryBatch(resolved);
      } on NetworkException catch (error) {
        reachable = false;
        failures = <String, String>{
          for (final package in resolved) package.key: error.message,
        };
      }
    }

    final packages = <DepsPackage>[];
    for (final package in resolved) {
      final found = advisories[package.key] ?? const <OsvVulnerability>[];
      packages.add(DepsPackage(
        name: package.name,
        version: package.version,
        vulnerabilities:
            found.map((vuln) => _toVulnerability(vuln)).toList(growable: false),
        error: failures[package.key],
      ));
    }
    packages.sort((a, b) {
      // Packages with findings first, worst first, then alphabetically.
      final byFindings = (b.hasFindings ? 1 : 0) - (a.hasFindings ? 1 : 0);
      if (byFindings != 0) return byFindings;
      final bySeverity = (b.worst?.index ?? -1).compareTo(a.worst?.index ?? -1);
      if (bySeverity != 0) return bySeverity;
      return a.name.compareTo(b.name);
    });

    return DepsReport(
      rootPath: rootPath,
      lockPath: lockPath,
      generatedAt: at,
      packages: packages,
      reachable: reachable,
      toolVersion: toolVersion,
    );
  }

  static DepsVulnerability _toVulnerability(OsvVulnerability vuln) =>
      DepsVulnerability(
        id: vuln.id,
        cve: vuln.cve,
        cwe: vuln.cwe,
        severity: vuln.severity,
        score: vuln.cvssScore,
        fixedVersion:
            vuln.fixedVersions.isEmpty ? null : vuln.fixedVersions.first,
        url: vuln.reference ?? 'https://osv.dev/vulnerability/${vuln.id}',
        summary: vuln.summary,
      );
}
