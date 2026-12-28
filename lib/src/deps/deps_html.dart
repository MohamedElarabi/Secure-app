import '../i18n/strings.dart';
import 'deps_report.dart';
import 'vuln_explainer.dart';

/// A standalone dependency report in one language.
///
/// The file is meant to be attached to a ticket or opened offline: no external
/// stylesheet, no script, no font. The Arabic file is right to left and the
/// English one left to right, and each names its language in `lang` and `dir`.
class DepsHtml {
  DepsHtml({this.version = ''});

  final String version;

  String render(DepsReport report, L10n l10n) {
    final rtl = l10n.isRtl;
    final buffer = StringBuffer();
    buffer.writeln('<!DOCTYPE html>');
    buffer.writeln('<html lang="${l10n.languageCode}" '
        'dir="${rtl ? 'rtl' : 'ltr'}">');
    buffer.writeln('<head>');
    buffer.writeln('<meta charset="utf-8">');
    buffer.writeln(
        '<meta name="viewport" content="width=device-width, initial-scale=1">');
    buffer.writeln(
        '<title>${_e(l10n.t('deps.report.heading'))} · secure_app</title>');
    buffer.writeln('<style>$_css</style>');
    buffer.writeln('</head>');
    buffer.writeln('<body>');
    buffer.writeln('<main>');
    _writeHeader(buffer, report, l10n);
    _writeSummary(buffer, report, l10n);
    _writeFindings(buffer, report, l10n);
    _writeClean(buffer, report, l10n);
    _writeUnreachable(buffer, report, l10n);
    _writeFooter(buffer, l10n);
    buffer.writeln('</main>');
    buffer.writeln('</body>');
    buffer.writeln('</html>');
    return buffer.toString();
  }

  void _writeHeader(StringBuffer buffer, DepsReport report, L10n l10n) {
    buffer.writeln('<header>');
    buffer.writeln('<div class="brand">secure_app '
        '<span class="version">$version</span></div>');
    buffer.writeln('<h1>${_e(l10n.t('deps.report.heading'))}</h1>');
    buffer.writeln('<dl class="meta">');
    buffer.writeln('<div><dt>${_e(l10n.t('deps.report.project'))}</dt>'
        '<dd><bdi dir="ltr">${_e(report.rootPath)}</bdi></dd></div>');
    buffer.writeln('<div><dt>${_e(l10n.t('deps.report.generated'))}</dt>'
        '<dd>${_e(report.generatedAt.toLocal().toString().split('.').first)}</dd></div>');
    if (report.lockPath.isNotEmpty) {
      buffer.writeln('<div><dt>${_e(l10n.t('deps.report.lockfile'))}</dt>'
          '<dd><bdi dir="ltr">${_e(report.lockPath)}</bdi></dd></div>');
    }
    buffer.writeln('</dl>');
    buffer.writeln('</header>');
  }

  void _writeSummary(StringBuffer buffer, DepsReport report, L10n l10n) {
    buffer.writeln('<section class="cards">');
    buffer.writeln(_card(
        '${report.packages.length}', l10n.t('deps.report.packages'), 'plain'));
    buffer.writeln(_card('${report.vulnerable.length}',
        l10n.t('deps.report.vulnerablePackages'), 'warn'));
    buffer.writeln(
        _card('${report.highCount}', l10n.t('deps.report.high'), 'bad'));
    if (report.unreachable.isNotEmpty) {
      buffer.writeln(_card('${report.unreachable.length}',
          l10n.t('deps.report.unreachable'), 'warn'));
    }
    buffer.writeln('</section>');
    if (!report.reachable && report.packages.isNotEmpty) {
      buffer.writeln('<p class="note bad">'
          '${_e(l10n.t('deps.unreachable.all'))}</p>');
    }
  }

  String _card(String number, String label, String tone) =>
      '<div class="card $tone"><span class="num">$number</span>'
      '<span class="label">${_e(label)}</span></div>';

  void _writeFindings(StringBuffer buffer, DepsReport report, L10n l10n) {
    final findings = <DepsFinding>[
      for (final package in report.packages)
        for (final vuln in package.vulnerabilities)
          DepsFinding(package: package, vulnerability: vuln),
    ]..sort((a, b) {
        final bySeverity = b.vulnerability.severity.index
            .compareTo(a.vulnerability.severity.index);
        if (bySeverity != 0) return bySeverity;
        return a.package.name.compareTo(b.package.name);
      });

    buffer.writeln('<section class="findings">');
    buffer.writeln('<h2>${_e(l10n.t('deps.report.findings'))} '
        '(${findings.length})</h2>');
    if (findings.isEmpty) {
      buffer.writeln('<p class="clean">${_e(l10n.t('deps.report.clean'))}</p>');
      buffer.writeln('</section>');
      return;
    }
    for (final finding in findings) {
      final explanation = explainVulnerability(finding, l10n);
      final severity = finding.vulnerability.severity;
      buffer.writeln('<article class="finding sev-${severity.id}">');
      buffer
          .writeln('<h3><bdi dir="ltr">${_e(finding.packageLabel)}</bdi></h3>');
      buffer.writeln('<p class="chips">'
          '<span class="chip sev-${severity.id}">'
          '${_e(_severityLabel(finding, l10n))}</span>'
          '${finding.vulnerability.cwe == null ? '' : '<span class="chip mono">${_e(finding.vulnerability.cwe!)}</span>'}'
          '</p>');
      buffer.writeln(_block(l10n.t('deps.label.problem'), explanation.problem));
      buffer.writeln(_block(l10n.t('deps.label.impact'), explanation.impact));
      buffer.writeln(_block(l10n.t('deps.label.fix'), _fixText(finding, l10n)));
      buffer.writeln('<p class="ref"><span class="label">'
          '${_e(l10n.t('deps.label.reference'))}</span> '
          '<a href="${_e(finding.vulnerability.url ?? 'https://osv.dev/vulnerability/${finding.vulnerability.id}')}" '
          'dir="ltr">${_e(_reference(finding))}</a></p>');
      buffer.writeln('</article>');
    }
    buffer.writeln('</section>');
  }

  void _writeClean(StringBuffer buffer, DepsReport report, L10n l10n) {
    if (report.clean.isEmpty) return;
    buffer.writeln('<section class="clean-list">');
    buffer.writeln('<h2>${_e(l10n.t('deps.report.cleanPackages'))} '
        '(${report.clean.length})</h2>');
    buffer.writeln('<ul>');
    for (final package in report.clean) {
      buffer.writeln('<li><bdi dir="ltr">${_e(package.name)} '
          '${_e(package.version)}</bdi></li>');
    }
    buffer.writeln('</ul>');
    buffer.writeln('</section>');
  }

  void _writeUnreachable(StringBuffer buffer, DepsReport report, L10n l10n) {
    if (report.unreachable.isEmpty) return;
    buffer.writeln('<section class="unreachable">');
    buffer.writeln('<h2>${_e(l10n.t('deps.report.unreachable'))} '
        '(${report.unreachable.length})</h2>');
    buffer.writeln('<p>${_e(l10n.t('deps.unreachable.line'))}</p>');
    buffer.writeln('<ul>');
    for (final package in report.unreachable) {
      buffer.writeln('<li><bdi dir="ltr">${_e(package.name)} '
          '${_e(package.version)}</bdi> — ${_e(package.error ?? '')}</li>');
    }
    buffer.writeln('</ul>');
    buffer.writeln('</section>');
  }

  void _writeFooter(StringBuffer buffer, L10n l10n) {
    buffer.writeln('<footer>');
    buffer.writeln('<p>${_e(l10n.t('deps.report.footer'))}</p>');
    buffer.writeln('</footer>');
  }

  String _block(String label, String body) => '<div class="block">'
      '<span class="label">${_e(label)}</span>'
      '<p>${_e(body)}</p></div>';

  String _severityLabel(DepsFinding finding, L10n l10n) {
    final band = l10n.t('ui.severity.${finding.vulnerability.severity.id}');
    final score = finding.score;
    if (score == null) {
      return l10n.t('deps.severity.bandOnly', <String, String>{'band': band});
    }
    return l10n.t('deps.severity.withScore',
        <String, String>{'band': band, 'score': score.toStringAsFixed(1)});
  }

  String _fixText(DepsFinding finding, L10n l10n) {
    final fixed = finding.vulnerability.fixedVersion;
    if (fixed == null) return l10n.t('deps.fix.none');
    return l10n.t('deps.fix.upgrade',
        <String, String>{'package': finding.package.name, 'version': fixed});
  }

  String _reference(DepsFinding finding) {
    final cve = finding.vulnerability.cve;
    return cve == null
        ? finding.vulnerability.id
        : '${finding.vulnerability.id} ($cve)';
  }

  static String _e(String value) => value
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;');

  static const String _css = '''
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Tahoma, sans-serif;
  background: #f6f7f9; color: #16181d; line-height: 1.55; }
main { max-width: 860px; margin: 0 auto; padding: 32px 20px 64px; }
header { border-bottom: 1px solid #dfe3ea; padding-bottom: 16px; margin-bottom: 24px; }
.brand { font-weight: 700; letter-spacing: .2px; }
.brand .version { color: #6b7280; font-weight: 400; }
h1 { font-size: 26px; margin: 12px 0 16px; }
h2 { font-size: 18px; margin: 32px 0 12px; }
.meta { display: grid; gap: 4px; margin: 0; font-size: 13px; color: #4b5563; }
.meta div { display: flex; gap: 8px; }
.meta dt { min-width: 96px; color: #6b7280; }
.meta dd { margin: 0; }
.cards { display: flex; gap: 12px; flex-wrap: wrap; }
.card { flex: 1 1 140px; background: #fff; border: 1px solid #e5e7eb;
  border-radius: 10px; padding: 14px 16px; display: flex; flex-direction: column; }
.card .num { font-size: 26px; font-weight: 700; }
.card .label { font-size: 12px; color: #6b7280; }
.card.bad .num { color: #b42318; }
.card.warn .num { color: #b54708; }
.finding { background: #fff; border: 1px solid #e5e7eb; border-inline-start: 4px solid #9ca3af;
  border-radius: 10px; padding: 16px 18px; margin-bottom: 14px; }
.finding.sev-critical { border-inline-start-color: #7c3aed; }
.finding.sev-high { border-inline-start-color: #b42318; }
.finding.sev-medium { border-inline-start-color: #b54708; }
.finding.sev-low { border-inline-start-color: #0f766e; }
.finding h3 { margin: 0 0 8px; font-size: 17px; }
.chips { display: flex; gap: 8px; flex-wrap: wrap; margin: 0 0 12px; }
.chip { font-size: 12px; padding: 2px 8px; border-radius: 999px;
  background: #eef1f5; color: #374151; }
.chip.sev-high { background: #fee4e2; color: #912018; }
.chip.sev-critical { background: #f4ebff; color: #5925dc; }
.chip.sev-medium { background: #fef0c7; color: #93370d; }
.chip.sev-low { background: #d1fadf; color: #05603a; }
.block { margin: 10px 0; }
.block .label { display: block; font-size: 12px; font-weight: 600;
  color: #6b7280; text-transform: uppercase; letter-spacing: .04em; }
.block p { margin: 2px 0 0; }
.ref { margin: 12px 0 0; font-size: 13px; color: #6b7280; }
.ref a { color: #1d4ed8; word-break: break-all; }
.clean { color: #05603a; }
.clean-list ul, .unreachable ul { padding-inline-start: 20px; margin: 0; font-size: 14px; }
.note.bad { background: #fee4e2; color: #912018; padding: 10px 12px; border-radius: 8px; }
footer { margin-top: 40px; font-size: 12px; color: #6b7280; }
@media (prefers-color-scheme: dark) {
  body { background: #0f1115; color: #e6e8ee; }
  .card, .finding { background: #171a21; border-color: #262b36; }
  .meta, .meta dt, .block .label, .ref, footer { color: #9aa3b2; }
  .chip { background: #262b36; color: #d5d9e2; }
}
''';
}
