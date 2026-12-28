import '../deps/deps_report.dart';
import 'finding.dart';
import 'protection_status.dart';
import 'severity.dart';

/// A finding the config muted, kept so reports can show it.
class MutedFinding {
  const MutedFinding({required this.finding, this.until, this.reason});

  final Finding finding;
  final DateTime? until;
  final String? reason;
}

/// A check that did not run, or ran with reduced coverage, and why.
class SkippedCheck {
  const SkippedCheck(
      {required this.checkId,
      required this.reasonKey,
      this.params = const <String, String>{}});

  final String checkId;

  /// Catalogue key explaining the skip, e.g. `skip.offline`.
  final String reasonKey;

  final Map<String, String> params;
}

class ScanResult {
  ScanResult({
    required this.rootPath,
    required this.languageCode,
    required this.findings,
    required this.muted,
    required this.skipped,
    required this.checksRun,
    required this.startedAt,
    required this.finishedAt,
    required this.failOn,
    this.projectTypeKey = 'project.type.unknown',
    this.projectEvidence = '',
    this.protectionStatus = const <ProtectionStatus>[],
    this.dependencies,
  });

  final String rootPath;
  final String languageCode;
  final List<Finding> findings;
  final List<MutedFinding> muted;
  final List<SkippedCheck> skipped;
  final List<String> checksRun;
  final DateTime startedAt;
  final DateTime finishedAt;

  /// Severity that makes the process exit non-zero, or null when CI failure is
  /// disabled (`fail_on: none`).
  final Severity? failOn;

  /// Catalogue key for the detected project type.
  final String projectTypeKey;

  /// Why that type was detected, shown next to it.
  final String projectEvidence;

  /// One entry per hardening area, detected or not, when the check ran.
  final List<ProtectionStatus> protectionStatus;

  /// The dependency scan, when one ran. It is its own section with its own
  /// count: its advisories never join [findings] or [total].
  final DepsReport? dependencies;

  /// The same result with the dependency section attached.
  ScanResult withDependencies(DepsReport report) => ScanResult(
        rootPath: rootPath,
        languageCode: languageCode,
        findings: findings,
        muted: muted,
        skipped: skipped,
        checksRun: checksRun,
        startedAt: startedAt,
        finishedAt: finishedAt,
        failOn: failOn,
        projectTypeKey: projectTypeKey,
        projectEvidence: projectEvidence,
        protectionStatus: protectionStatus,
        dependencies: report,
      );

  Map<String, int> get countsBySeverity {
    final counts = <String, int>{
      for (final severity in Severity.values) severity.id: 0
    };
    for (final finding in findings) {
      counts[finding.severity.id] = (counts[finding.severity.id] ?? 0) + 1;
    }
    return counts;
  }

  /// Findings that are a real problem. An info finding is a note: it explains
  /// what could not be checked, and it must never inflate the problem count.
  List<Finding> get problems =>
      findings.where((finding) => finding.severity != Severity.info).toList();

  /// The notes: info findings, shown under their own heading.
  List<Finding> get notes =>
      findings.where((finding) => finding.severity == Severity.info).toList();

  /// The number of problems, not counting notes.
  int get total => problems.length;

  /// Findings at or above the configured threshold.
  List<Finding> get failing {
    final threshold = failOn;
    if (threshold == null) return const <Finding>[];
    return findings
        .where((finding) => finding.severity.isAtLeast(threshold))
        .toList();
  }

  bool get shouldFail => failing.isNotEmpty;

  Duration get duration => finishedAt.difference(startedAt);

  /// 0 when the scan passes the threshold, 1 when it does not.
  int get exitCode => shouldFail ? 1 : 0;
}
