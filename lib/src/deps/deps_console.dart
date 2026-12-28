import '../i18n/strings.dart';
import '../models/severity.dart';
import '../util/ansi.dart';
import 'deps_report.dart';
import 'vuln_explainer.dart';

/// The terminal report for `secure_app deps`.
///
/// The order inside a finding is deliberate: what it is, what it means for the
/// app, how bad it is, what fixes it, and only then the id. The id is a lookup
/// key, never the explanation.
class DepsConsole {
  DepsConsole({this.useColor = true, this.version = ''});

  final bool useColor;
  final String version;

  String render(DepsReport report, L10n l10n) {
    final buffer = StringBuffer();
    final findings = _findings(report);

    buffer.writeln(_paint('secure_app $version · deps', Ansi.bold));
    buffer.writeln();
    if (!report.reachable && report.packages.isNotEmpty) {
      buffer.writeln(_paint(l10n.t('deps.unreachable.all'), Ansi.red));
      buffer.writeln();
    }
    buffer.writeln(_paint(_heading(report, l10n), Ansi.bold));
    buffer.writeln();

    if (findings.isEmpty) {
      for (final package in report.clean) {
        buffer.writeln(_cleanLine(package, l10n));
      }
    } else {
      for (final finding in findings) {
        _writeFinding(buffer, finding, l10n);
      }
      if (report.clean.isNotEmpty) {
        for (final package in report.clean) {
          buffer.writeln(_cleanLine(package, l10n));
        }
      }
    }

    if (report.unreachable.isNotEmpty) {
      for (final package in report.unreachable) {
        buffer.writeln(_paint(
            '? ${package.name} ${package.version} — ${l10n.t('deps.unreachable.line')}',
            Ansi.yellow));
        buffer.writeln(_paint('  ${package.error}', Ansi.dim));
      }
    }

    buffer.writeln();
    buffer.writeln(_paint(_verdict(report, l10n), Ansi.bold));
    return buffer.toString();
  }

  /// Every advisory, worst first, then by package name.
  List<DepsFinding> _findings(DepsReport report) {
    final findings = <DepsFinding>[
      for (final package in report.packages)
        for (final vuln in package.vulnerabilities)
          DepsFinding(package: package, vulnerability: vuln),
    ];
    findings.sort((a, b) {
      final bySeverity = b.vulnerability.severity.index
          .compareTo(a.vulnerability.severity.index);
      if (bySeverity != 0) return bySeverity;
      final byScore = (b.score ?? -1).compareTo(a.score ?? -1);
      if (byScore != 0) return byScore;
      return a.package.name.compareTo(b.package.name);
    });
    return findings;
  }

  String _heading(DepsReport report, L10n l10n) {
    final vulns = report.totalVulnerabilities;
    final vulnerable = report.vulnerable.length;
    if (vulns == 0) return l10n.t('deps.header.zero');
    if (vulns == 1) return l10n.t('deps.header.one');
    // Two advisories in one package must not read "2 problems in 1 packages".
    if (vulnerable == 1) {
      return l10n
          .t('deps.header.onePackage', <String, String>{'vulns': '$vulns'});
    }
    return l10n.t('deps.header', <String, String>{
      'vulns': '$vulns',
      'packages': '$vulnerable',
    });
  }

  /// Picks the singular key for a count of one, and falls back to the plural
  /// key when a language does not carry one.
  String _counted(L10n l10n, String base, int count, Map<String, String> vars) {
    final key = count == 1 ? '$base.one' : base;
    return l10n.t(l10n.has(key) ? key : base, vars);
  }

  void _writeFinding(StringBuffer buffer, DepsFinding finding, L10n l10n) {
    final explanation = explainVulnerability(finding, l10n);
    final severity = _severityLabel(finding, l10n);
    buffer.writeln(_paint('✗ ${finding.packageLabel}',
        _severityColor(finding.vulnerability.severity)));
    buffer.writeln('  ${l10n.t('deps.label.problem')}: ${explanation.problem}');
    buffer.writeln('  ${l10n.t('deps.label.impact')}: ${explanation.impact}');
    buffer.writeln('  ${l10n.t('deps.label.severity')}: $severity');
    buffer.writeln('  ${l10n.t('deps.label.fix')}: ${_fixLine(finding, l10n)}');
    buffer
        .writeln('  ${l10n.t('deps.label.reference')}: ${_reference(finding)}');
    buffer.writeln();
  }

  String _cleanLine(DepsPackage package, L10n l10n) => _paint(
      '✓ ${package.name} ${package.version} — ${l10n.t('deps.clean.line')}',
      Ansi.green);

  String _severityLabel(DepsFinding finding, L10n l10n) {
    final band = l10n.t('ui.severity.${finding.vulnerability.severity.id}');
    final score = finding.score;
    if (score == null) {
      return l10n.t('deps.severity.bandOnly', <String, String>{'band': band});
    }
    return l10n.t('deps.severity.withScore',
        <String, String>{'band': band, 'score': score.toStringAsFixed(1)});
  }

  String _fixLine(DepsFinding finding, L10n l10n) {
    final fixed = finding.vulnerability.fixedVersion;
    if (fixed == null) return l10n.t('deps.fix.none');
    return l10n.t('deps.fix.upgrade',
        <String, String>{'package': finding.package.name, 'version': fixed});
  }

  String _reference(DepsFinding finding) {
    final cve = finding.vulnerability.cve;
    final id = finding.vulnerability.id;
    return cve == null ? id : '$id ($cve)';
  }

  String _verdict(DepsReport report, L10n l10n) {
    if (!report.reachable && report.packages.isNotEmpty) {
      return l10n.t('deps.verdict.unknown');
    }
    if (report.totalVulnerabilities == 0) {
      return _counted(l10n, 'deps.verdict.none', report.packages.length,
          <String, String>{'packages': '${report.packages.length}'});
    }
    final worst = report.worst;
    final key = switch (worst) {
      Severity.critical => 'deps.verdict.critical',
      Severity.high => 'deps.verdict.high',
      _ => 'deps.verdict.medium',
    };
    final count = report.packages.fold<int>(
        0,
        (sum, package) =>
            sum +
            package.vulnerabilities
                .where((vuln) => vuln.severity == worst)
                .length);
    return _counted(l10n, key, count, <String, String>{'count': '$count'});
  }

  String _severityColor(Severity severity) => switch (severity) {
        Severity.critical => Ansi.magenta,
        Severity.high => Ansi.red,
        Severity.medium => Ansi.yellow,
        _ => Ansi.green,
      };

  String _paint(String text, String code) =>
      Ansi.paint(text, code, enabled: useColor);
}
