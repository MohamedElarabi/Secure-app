import 'dart:async';
import 'dart:convert';

import 'package:yaml/yaml.dart';

import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../models/lockfile.dart';
import '../models/severity.dart';
import '../net/http_client.dart';
import '../net/osv_client.dart';

/// Matches resolved versions against OSV.dev, and flags packages that have not
/// shipped a release in 24 months.
class DependencyCheck extends Check {
  @override
  String get id => 'SA-DEPS';

  @override
  List<String> get ruleIds => const <String>[
        'SA-DEPS-VULNERABLE',
        'SA-DEPS-STALE',
        'SA-DEPS-NO_OSV_ECOSYSTEM',
      ];

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  /// Default months before a package counts as unmaintained, used when the
  /// config does not override it.
  static const int defaultStaleAfterMonths = 24;

  /// Upper bound on staleness lookups so a large lockfile stays fast.
  static const int maxStalenessLookups = 60;

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final findings = <Finding>[];
    final packages = <ResolvedPackage>[];
    final cocoapods = <ResolvedPackage>[];

    for (final file in context.files) {
      switch (file.basename) {
        case 'pubspec.lock':
          packages
              .addAll(LockfileParser.pubspecLock(file.text, file.relativePath));
        case 'package-lock.json':
          packages.addAll(
              LockfileParser.packageLockJson(file.text, file.relativePath));
        case 'yarn.lock':
          packages
              .addAll(LockfileParser.yarnLock(file.text, file.relativePath));
        case 'Podfile.lock':
          cocoapods
              .addAll(LockfileParser.podfileLock(file.text, file.relativePath));
      }
    }

    if (packages.isEmpty && cocoapods.isEmpty) {
      context.skip(id, 'skip.noLockfile');
      return findings;
    }

    if (cocoapods.isNotEmpty) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-DEPS-NO_OSV_ECOSYSTEM',
        messageKey: 'DEPS.NO_OSV_ECOSYSTEM',
        severity: Severity.info,
        masvs: 'MASVS-CODE-3',
        file: cocoapods.first.sourceFile,
        params: <String, String>{
          'count': '${cocoapods.length}',
          'ecosystem': 'CocoaPods',
        },
        evidence: 'OSV has no CocoaPods ecosystem; these pods are unverified',
        referenceUrl:
            'https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt',
      ));
    }

    final osv = context.osv;
    if (context.offline || osv == null) {
      context.skip(id, 'skip.offline');
      return findings;
    }

    Map<String, List<OsvVulnerability>> advisories;
    try {
      advisories = await osv.queryBatch(packages);
    } on NetworkException catch (error) {
      context.skip(id, 'skip.osvUnreachable',
          params: <String, String>{'error': error.message});
      return findings;
    }

    for (final package in packages) {
      final found = advisories[package.key] ?? const <OsvVulnerability>[];
      for (final advisory in found) {
        findings.add(Finding(
          checkId: id,
          ruleId: 'SA-DEPS-VULNERABLE',
          messageKey: 'DEPS.VULNERABLE',
          severity: advisory.severity,
          masvs: 'MASVS-CODE-3',
          file: package.sourceFile,
          line: package.line,
          params: <String, String>{
            'package': package.name,
            'version': package.version,
            'vulnId': advisory.id,
            'aliases': advisory.aliasLabel,
            'fixed': advisory.fixedLabel.isEmpty
                ? 'a newer release'
                : advisory.fixedLabel,
          },
          evidence: advisory.summary,
          referenceUrl: advisory.reference ??
              'https://osv.dev/vulnerability/${advisory.id}',
        ));
      }
    }

    findings.addAll(await _stalePackages(context, packages));
    return findings;
  }

  Future<List<Finding>> _stalePackages(
      ScanContext context, List<ResolvedPackage> packages) async {
    final releases = context.releases;
    if (releases == null) return const <Finding>[];

    final direct = _directDependencyNames(context);
    final candidates = packages
        .where((package) =>
            package.ecosystem == 'Pub' || package.ecosystem == 'npm')
        .where((package) => direct.isEmpty || direct.contains(package.name))
        .take(maxStalenessLookups)
        .toList();
    if (candidates.isEmpty) return const <Finding>[];

    final findings = <Finding>[];
    const concurrency = 6;
    for (var start = 0; start < candidates.length; start += concurrency) {
      final chunk = candidates.sublist(
        start,
        start + concurrency > candidates.length
            ? candidates.length
            : start + concurrency,
      );
      final results = await Future.wait(chunk.map((package) async {
        final latest =
            await releases.latestRelease(package.name, package.ecosystem);
        return MapEntry(package, latest);
      }));
      for (final entry in results) {
        final latest = entry.value;
        if (latest == null) continue;
        final months = _monthsBetween(latest, context.now);
        if (months < context.config.staleAfterMonths) continue;
        findings.add(Finding(
          checkId: id,
          ruleId: 'SA-DEPS-STALE',
          messageKey: 'DEPS.STALE',
          severity: Severity.low,
          masvs: 'MASVS-CODE-3',
          file: entry.key.sourceFile,
          line: entry.key.line,
          params: <String, String>{
            'package': entry.key.name,
            'version': entry.key.version,
            'months': '$months',
            'lastRelease': _formatDate(latest),
          },
          evidence: 'last release ${_formatDate(latest)}',
          referenceUrl: entry.key.ecosystem == 'Pub'
              ? 'https://pub.dev/packages/${entry.key.name}/versions'
              : 'https://www.npmjs.com/package/${entry.key.name}?activeTab=versions',
        ));
      }
    }
    return findings;
  }

  /// Names declared directly in pubspec.yaml or package.json.
  static Set<String> _directDependencyNames(ScanContext context) {
    final names = <String>{};
    for (final file in context.basenameIs('pubspec.yaml')) {
      final Object? document;
      try {
        document = loadYaml(file.text);
      } catch (_) {
        continue;
      }
      if (document is! YamlMap) continue;
      for (final section in <String>['dependencies', 'dev_dependencies']) {
        final value = document[section];
        if (value is YamlMap) {
          names.addAll(value.keys.map((key) => key.toString()));
        }
      }
    }
    for (final file in context.basenameIs('package.json')) {
      try {
        final decoded = jsonDecode(file.text);
        if (decoded is! Map) continue;
        for (final section in <String>['dependencies', 'devDependencies']) {
          final value = decoded[section];
          if (value is Map) {
            names.addAll(value.keys.map((key) => key.toString()));
          }
        }
      } on FormatException {
        continue;
      }
    }
    return names;
  }

  static int _monthsBetween(DateTime from, DateTime to) {
    var months = (to.year - from.year) * 12 + (to.month - from.month);
    if (to.day < from.day) months -= 1;
    return months < 0 ? 0 : months;
  }

  static String _formatDate(DateTime date) =>
      '${date.year.toString().padLeft(4, '0')}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')}';
}
