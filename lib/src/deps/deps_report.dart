import '../models/severity.dart';
import 'cvss.dart';

/// One advisory, reduced to what a dependency report shows.
class DepsVulnerability {
  const DepsVulnerability({
    required this.id,
    required this.severity,
    this.cve,
    this.cwe,
    this.score,
    this.fixedVersion,
    this.url,
    this.summary,
  });

  /// The OSV id, usually a GHSA.
  final String id;

  /// The CVE the advisory is also known by, when it has one.
  final String? cve;

  /// The CWE class the advisory names, such as `CWE-93`.
  final String? cwe;

  final Severity severity;

  /// CVSS v3 base score, when the advisory carries a vector.
  final double? score;

  /// First version that fixes it, when the advisory names one.
  final String? fixedVersion;

  final String? url;

  /// The advisory's own English summary, used only when the class is unknown.
  final String? summary;

  String get reference => id;
}

/// One resolved package and what OSV said about it.
class DepsPackage {
  const DepsPackage({
    required this.name,
    required this.version,
    this.vulnerabilities = const <DepsVulnerability>[],
    this.error,
  });

  final String name;
  final String version;
  final List<DepsVulnerability> vulnerabilities;

  /// Why OSV could not answer for this package. A package with an error is
  /// never counted as clean.
  final String? error;

  bool get hasFindings => vulnerabilities.isNotEmpty;

  bool get isClean => vulnerabilities.isEmpty && error == null;

  Severity? get worst {
    Severity? highest;
    for (final vuln in vulnerabilities) {
      if (highest == null || vuln.severity.index > highest.index) {
        highest = vuln.severity;
      }
    }
    return highest;
  }

  Map<String, dynamic> toJson() => <String, dynamic>{
        'name': name,
        'version': version,
        'clean': isClean,
        if (error != null) 'error': error,
        'vulnerabilities': vulnerabilities
            .map((vuln) => <String, dynamic>{
                  'id': vuln.id,
                  if (vuln.cve != null) 'cve': vuln.cve,
                  if (vuln.cwe != null) 'cwe': vuln.cwe,
                  'severity': vuln.severity.id,
                  if (vuln.score != null) 'cvss': vuln.score,
                  if (vuln.fixedVersion != null) 'fixedIn': vuln.fixedVersion,
                  if (vuln.url != null) 'url': vuln.url,
                  if (vuln.summary != null) 'summary': vuln.summary,
                })
            .toList(),
      };
}

/// The result of one dependency scan: every resolved package, its advisories,
/// and which packages OSV could not answer for.
class DepsReport {
  const DepsReport({
    required this.rootPath,
    required this.lockPath,
    required this.generatedAt,
    required this.packages,
    required this.reachable,
    this.toolVersion = '',
  });

  /// An empty report, used when the project has no lockfile at all.
  factory DepsReport.empty(String rootPath,
          {String toolVersion = '', DateTime? at}) =>
      DepsReport(
        rootPath: rootPath,
        lockPath: '',
        generatedAt: at ?? DateTime.now(),
        packages: const <DepsPackage>[],
        reachable: false,
        toolVersion: toolVersion,
      );

  final String rootPath;
  final String lockPath;
  final DateTime generatedAt;
  final List<DepsPackage> packages;

  /// False when OSV could not be reached at all, so nothing here is a verdict.
  final bool reachable;

  final String toolVersion;

  bool get isEmpty => packages.isEmpty;

  List<DepsPackage> get vulnerable =>
      packages.where((package) => package.hasFindings).toList();

  List<DepsPackage> get unreachable =>
      packages.where((package) => package.error != null).toList();

  List<DepsPackage> get clean =>
      packages.where((package) => package.isClean).toList();

  int get totalVulnerabilities => packages.fold<int>(
      0, (sum, package) => sum + package.vulnerabilities.length);

  int get highCount => packages.fold<int>(
      0,
      (sum, package) =>
          sum +
          package.vulnerabilities
              .where((vuln) => vuln.severity.isAtLeast(Severity.high))
              .length);

  int get criticalCount => packages.fold<int>(
      0,
      (sum, package) =>
          sum +
          package.vulnerabilities
              .where((vuln) => vuln.severity == Severity.critical)
              .length);

  /// True when anything at or above [threshold] is present.
  bool hasAtLeast(Severity threshold) =>
      packages.any((package) => package.vulnerabilities
          .any((vuln) => vuln.severity.isAtLeast(threshold)));

  /// The highest severity found, for the closing verdict line.
  Severity? get worst {
    Severity? highest;
    for (final package in packages) {
      final packageWorst = package.worst;
      if (packageWorst == null) continue;
      if (highest == null || packageWorst.index > highest.index) {
        highest = packageWorst;
      }
    }
    return highest;
  }

  /// Machine readable form. `schemaVersion` is this report's own, so a CI job
  /// can read the file without knowing the scan report's schema.
  Map<String, dynamic> toJson() => <String, dynamic>{
        'schemaVersion': '1',
        'kind': 'dependencies',
        'tool': <String, dynamic>{'name': 'secure_app', 'version': toolVersion},
        'generatedAt': generatedAt.toIso8601String(),
        'root': rootPath,
        if (lockPath.isNotEmpty) 'lockfile': lockPath,
        'reachable': reachable,
        'summary': <String, dynamic>{
          'packages': packages.length,
          'vulnerablePackages': vulnerable.length,
          'vulnerabilities': totalVulnerabilities,
          'high': highCount,
          'critical': criticalCount,
          'unreachable': unreachable.length,
          'worst': worst?.id,
        },
        'packages': packages.map((package) => package.toJson()).toList(),
      };
}

/// One advisory joined with the package it was found in, ready to explain.
class DepsFinding {
  const DepsFinding({
    required this.package,
    required this.vulnerability,
  });

  final DepsPackage package;
  final DepsVulnerability vulnerability;

  String get packageLabel => '${package.name} ${package.version}';

  /// The score the report prints: the CVSS base score when the advisory has a
  /// vector, otherwise null and the band is shown on its own.
  double? get score => vulnerability.score;

  String get bandId => cvssBand(score) ?? vulnerability.severity.id;
}
