import '../deps/deps_report.dart';
import '../deps/vuln_explainer.dart';
import '../i18n/strings.dart';
import '../models/finding.dart';
import '../models/scan_result.dart';
import '../models/severity.dart';
import 'reporter.dart';

/// Standalone bilingual HTML report with a language toggle.
///
/// Every finding is rendered twice, once in English and once in Arabic, and the
/// document switches between them with a tiny inline script. No network access
/// and no external assets, so the file can be attached to a ticket or opened
/// offline.
class HtmlReporter implements Reporter {
  HtmlReporter({this.version = '0.1.0'});

  final String version;

  static final L10n _en = L10n('en');
  static final L10n _ar = L10n('ar');

  @override
  String render(ScanResult result, L10n l10n) {
    final buffer = StringBuffer();
    buffer.writeln('<!DOCTYPE html>');
    buffer.writeln('<html lang="en" dir="ltr" data-lang="en">');
    buffer.writeln('<head>');
    buffer.writeln('<meta charset="utf-8">');
    buffer.writeln(
        '<meta name="viewport" content="width=device-width, initial-scale=1">');
    buffer
        .writeln('<title>${_e(_en.t('ui.report.title'))} · secure_app</title>');
    buffer.writeln('<style>$_css</style>');
    buffer.writeln('</head>');
    buffer.writeln('<body>');
    _writeHeader(buffer, result);
    buffer.writeln('<main>');
    _writeSummary(buffer, result);
    _writeFindings(buffer, result);
    _writeDependencies(buffer, result);
    _writeMuted(buffer, result);
    _writeSkipped(buffer, result);
    _writeChecks(buffer, result);
    buffer.writeln('</main>');
    _writeFooter(buffer, result);
    buffer.writeln('<script>$_script</script>');
    buffer.writeln('</body>');
    buffer.writeln('</html>');
    return buffer.toString();
  }

  void _writeHeader(StringBuffer buffer, ScanResult result) {
    buffer.writeln('<header class="topbar">');
    buffer.writeln(
        '<div class="brand">secure_app <span class="version">$version</span></div>');
    buffer.writeln('<div class="switch" role="group" aria-label="Language">');
    buffer.writeln(
        '<button type="button" data-set-lang="en" class="active">English</button>');
    buffer.writeln('<button type="button" data-set-lang="ar">العربية</button>');
    buffer.writeln('</div>');
    buffer.writeln('</header>');
    buffer.writeln('<main>');
    buffer.writeln('<h1>${_bi('ui.report.title')}</h1>');
    buffer.writeln('<p class="subtitle">${_bi('ui.report.subtitle')}</p>');
    buffer.writeln('<dl class="meta">');
    buffer.writeln(_metaRow(
        'ui.report.root', '<bdi dir="ltr">${_e(result.rootPath)}</bdi>'));
    buffer
        .writeln(_metaRow('ui.report.projectType', _bi(result.projectTypeKey)));
    buffer.writeln(_metaRow('ui.report.generated',
        _e(result.finishedAt.toLocal().toString().split('.').first)));
    buffer.writeln('</dl>');
  }

  void _writeSummary(StringBuffer buffer, ScanResult result) {
    final counts = result.countsBySeverity;
    buffer.writeln('<section class="cards">');
    buffer.writeln(
        '<div class="card total"><span class="num">${result.total}</span>'
        '<span class="label">${_bi('ui.summary.total')}</span></div>');
    for (final severity in Severity.values.reversed) {
      final count = counts[severity.id] ?? 0;
      if (count == 0) continue;
      buffer.writeln(
          '<div class="card sev-${severity.id}"><span class="num">$count</span>'
          '<span class="label">${_bi('ui.severity.${severity.id}')}</span></div>');
    }
    buffer.writeln(
        '<div class="card muted"><span class="num">${result.muted.length}</span>'
        '<span class="label">${_bi('ui.summary.muted')}</span></div>');
    buffer.writeln('</section>');

    final verdict =
        result.shouldFail ? 'ui.summary.failed' : 'ui.summary.passed';
    buffer.writeln('<p class="verdict ${result.shouldFail ? 'fail' : 'pass'}">'
        '${_bi('ui.summary.result')}: ${_bi(verdict)}'
        '${result.failOn == null ? '' : ' · ${_bi('ui.summary.failOn')} ${_bi('ui.severity.${result.failOn!.id}')}'}'
        '</p>');
  }

  void _writeFindings(StringBuffer buffer, ScanResult result) {
    buffer.writeln('<section class="findings">');
    buffer.writeln('<h2>${_bi('ui.report.findings')} (${result.total})</h2>');
    if (result.problems.isEmpty) {
      buffer.writeln('<p class="clean">${_bi('ui.report.noFindings')}</p>');
      buffer.writeln('</section>');
      return;
    }
    for (final finding in result.problems) {
      buffer.writeln('<article class="finding sev-${finding.severity.id}">');
      buffer.writeln('<div class="chips">');
      buffer.writeln(
          '<span class="chip severity">${_bi('ui.severity.${finding.severity.id}')}</span>');
      buffer.writeln('<span class="chip mono">${_e(finding.checkId)}</span>');
      buffer.writeln('<span class="chip mono">${_e(finding.masvs)}</span>');
      if (finding.file != null) {
        buffer.writeln(
            '<span class="chip mono loc" dir="ltr">${_e(finding.location)}</span>');
      }
      buffer.writeln('</div>');
      buffer.writeln('<h3>${_biMessage(finding, 'title')}</h3>');
      buffer.writeln(_block('ui.report.why', _biMessage(finding, 'why')));
      buffer.writeln(_block('ui.report.fix', _biMessage(finding, 'fix')));
      final evidence = finding.evidence;
      if (evidence != null && evidence.isNotEmpty) {
        buffer.writeln(
            '<div class="block evidence"><h4>${_bi('ui.report.evidence')}</h4>'
            '<pre dir="ltr">${_e(evidence)}</pre></div>');
      }
      final reference = finding.referenceUrl;
      if (reference != null) {
        buffer.writeln('<p class="ref">${_bi('ui.report.reference')}: '
            '<a href="${_e(reference)}" rel="noreferrer noopener" target="_blank">${_e(reference)}</a></p>');
      }
      buffer.writeln('</article>');
    }
    buffer.writeln('</section>');
  }

  /// The dependency section: its own count, never added to the finding totals.
  void _writeDependencies(StringBuffer buffer, ScanResult result) {
    final deps = result.dependencies;
    if (deps == null || deps.packages.isEmpty) return;
    buffer.writeln('<section class="findings deps">');
    buffer.writeln('<h2>${_bi('deps.report.heading')} '
        '(${deps.totalVulnerabilities})</h2>');
    buffer.writeln('<p class="subtitle">${_bi('deps.report.subtitle')}</p>');

    final findings = <DepsFinding>[
      for (final package in deps.packages)
        for (final vuln in package.vulnerabilities)
          DepsFinding(package: package, vulnerability: vuln),
    ]..sort((a, b) {
        final bySeverity = b.vulnerability.severity.index
            .compareTo(a.vulnerability.severity.index);
        if (bySeverity != 0) return bySeverity;
        return a.package.name.compareTo(b.package.name);
      });

    for (final finding in findings) {
      final severity = finding.vulnerability.severity;
      buffer.writeln('<article class="finding sev-${severity.id}">');
      buffer.writeln('<h3 dir="ltr">${_e(finding.packageLabel)}</h3>');
      buffer.writeln('<div class="chips">');
      buffer.writeln(
          '<span class="chip severity">${_bi('ui.severity.${severity.id}')}</span>');
      final score = finding.score;
      if (score != null) {
        buffer.writeln('<span class="chip mono" dir="ltr">'
            'CVSS ${score.toStringAsFixed(1)}</span>');
      }
      if (finding.vulnerability.cwe != null) {
        buffer.writeln('<span class="chip mono">'
            '${_e(finding.vulnerability.cwe!)}</span>');
      }
      buffer.writeln('</div>');
      buffer
          .writeln(_block('deps.label.problem', _biExplanation(finding, true)));
      buffer
          .writeln(_block('deps.label.impact', _biExplanation(finding, false)));
      buffer.writeln(_block('deps.label.fix', _biFix(finding)));
      buffer.writeln('<p class="ref"><b>${_bi('deps.label.reference')}</b> '
          '<a dir="ltr" href="${_e(finding.vulnerability.url ?? 'https://osv.dev/vulnerability/${finding.vulnerability.id}')}">'
          '${_e(_reference(finding))}</a></p>');
      buffer.writeln('</article>');
    }

    if (deps.clean.isNotEmpty) {
      buffer.writeln('<h3>${_bi('deps.report.cleanPackages')} '
          '(${deps.clean.length})</h3>');
      buffer.writeln('<p class="clean" dir="ltr">'
          '${deps.clean.map((package) => _e('${package.name} ${package.version}')).join(' · ')}</p>');
    }
    if (deps.unreachable.isNotEmpty) {
      buffer.writeln('<h3>${_bi('deps.report.unreachable')} '
          '(${deps.unreachable.length})</h3>');
      buffer.writeln('<p>${_bi('deps.unreachable.line')}</p>');
      buffer.writeln('<p dir="ltr">'
          '${deps.unreachable.map((package) => _e('${package.name} ${package.version}')).join(' · ')}</p>');
    }
    buffer.writeln('</section>');
  }

  String _biExplanation(DepsFinding finding, bool problem) {
    final en = explainVulnerability(finding, _en);
    final ar = explainVulnerability(finding, _ar);
    return '<p class="lang lang-en">${_e(problem ? en.problem : en.impact)}</p>'
        '<p class="lang lang-ar" lang="ar" dir="rtl">'
        '${_e(problem ? ar.problem : ar.impact)}</p>';
  }

  String _biFix(DepsFinding finding) {
    final fixed = finding.vulnerability.fixedVersion;
    if (fixed == null) return _bi('deps.fix.none');
    final vars = <String, String>{
      'package': finding.package.name,
      'version': fixed,
    };
    return '<span class="lang lang-en">${_e(_en.t('deps.fix.upgrade', vars))}</span>'
        '<span class="lang lang-ar" lang="ar" dir="rtl">'
        '${_e(_ar.t('deps.fix.upgrade', vars))}</span>';
  }

  String _reference(DepsFinding finding) {
    final cve = finding.vulnerability.cve;
    return cve == null
        ? finding.vulnerability.id
        : '${finding.vulnerability.id} ($cve)';
  }

  void _writeMuted(StringBuffer buffer, ScanResult result) {
    if (result.muted.isEmpty) return;
    buffer.writeln('<section class="muted">');
    buffer.writeln(
        '<h2>${_bi('ui.report.mutedTitle')} (${result.muted.length})</h2>');
    buffer.writeln('<table><thead><tr>'
        '<th>${_bi('ui.report.rule')}</th>'
        '<th>${_bi('ui.report.location')}</th>'
        '<th>${_bi('ui.report.until')}</th>'
        '<th>${_bi('ui.report.reason')}</th>'
        '</tr></thead><tbody>');
    for (final muted in result.muted) {
      buffer.writeln('<tr><td class="mono">${_e(muted.finding.ruleId)}</td>'
          '<td class="mono">${_e(muted.finding.location)}</td>'
          '<td class="mono">${muted.until == null ? '—' : _e(_formatDate(muted.until!))}</td>'
          '<td>${_e(muted.reason ?? '')}</td></tr>');
    }
    buffer.writeln('</tbody></table>');
    buffer.writeln('</section>');
  }

  void _writeSkipped(StringBuffer buffer, ScanResult result) {
    if (result.skipped.isEmpty) return;
    buffer.writeln('<section class="skipped">');
    buffer.writeln(
        '<h2>${_bi('ui.report.skippedTitle')} (${result.skipped.length})</h2>');
    buffer.writeln('<ul>');
    for (final skipped in result.skipped) {
      final params = <String, String>{
        ...skipped.params,
        'type': _en.t('project.type.${skipped.params['type'] ?? 'unknown'}'),
      };
      final paramsAr = <String, String>{
        ...skipped.params,
        'type': _ar.t('project.type.${skipped.params['type'] ?? 'unknown'}'),
      };
      buffer.writeln('<li><span class="mono">${_e(skipped.checkId)}</span> — '
          '<span class="lang lang-en">${_e(_en.t(skipped.reasonKey, params))}</span>'
          '<span class="lang lang-ar" lang="ar" dir="rtl">${_e(_ar.t(skipped.reasonKey, paramsAr))}</span></li>');
    }
    buffer.writeln('</ul>');
    buffer.writeln('</section>');
  }

  void _writeChecks(StringBuffer buffer, ScanResult result) {
    if (result.checksRun.isEmpty) return;
    buffer.writeln('<section class="checks">');
    buffer.writeln('<h2>${_bi('ui.report.checksList')}</h2>');
    buffer
        .writeln('<p class="mono">${result.checksRun.map(_e).join(' · ')}</p>');
    buffer.writeln('</section>');
  }

  void _writeFooter(StringBuffer buffer, ScanResult result) {
    buffer.writeln('<footer>${_bi('ui.report.footer')}</footer>');
  }

  String _metaRow(String labelKey, String value) =>
      '<div><dt>${_bi(labelKey)}</dt><dd>$value</dd></div>';

  String _block(String labelKey, String content) =>
      '<div class="block"><h4>${_bi(labelKey)}</h4>$content</div>';

  /// Both languages for one catalogue key.
  String _bi(String key) =>
      '<span class="lang lang-en">${_e(_en.t(key))}</span>'
      '<span class="lang lang-ar" lang="ar" dir="rtl">${_e(_ar.t(key))}</span>';

  /// Both languages for a finding string, with its parameters filled in.
  String _biMessage(Finding finding, String part) {
    final key = '${finding.messageKey}.$part';
    final en = _en.t(key, finding.localizedParams(_en));
    final ar = _ar.t(key, finding.localizedParams(_ar));
    return '<span class="lang lang-en">${_e(en)}</span>'
        '<span class="lang lang-ar" lang="ar" dir="rtl">${_e(ar)}</span>';
  }

  static String _e(String value) => value
      .replaceAll('&', '&amp;')
      .replaceAll('<', '&lt;')
      .replaceAll('>', '&gt;')
      .replaceAll('"', '&quot;')
      .replaceAll("'", '&#39;');

  static String _formatDate(DateTime date) =>
      '${date.year.toString().padLeft(4, '0')}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')}';

  static const String _script = '''
(function () {
  var root = document.documentElement;
  function apply(lang) {
    root.setAttribute('data-lang', lang);
    root.setAttribute('lang', lang);
    root.setAttribute('dir', lang === 'ar' ? 'rtl' : 'ltr');
    var buttons = document.querySelectorAll('[data-set-lang]');
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].classList.toggle('active', buttons[i].getAttribute('data-set-lang') === lang);
    }
  }
  document.addEventListener('click', function (event) {
    var target = event.target.closest ? event.target.closest('[data-set-lang]') : null;
    if (!target) return;
    apply(target.getAttribute('data-set-lang'));
  });
  apply('en');
})();
''';

  static const String _css = '''
:root {
  --bg: #f7f8fa;
  --panel: #ffffff;
  --ink: #16181d;
  --muted: #5b6472;
  --line: #e3e6ec;
  --critical: #7c1fa2;
  --high: #c02626;
  --medium: #b87600;
  --low: #1f5fa8;
  --info: #5b6472;
  --pass: #1d7a45;
}
* { box-sizing: border-box; }
html[data-lang="ar"] body { direction: rtl; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--ink);
  font: 15px/1.6 -apple-system, BlinkMacSystemFont, "Segoe UI", Tahoma, "Noto Sans Arabic", Arial, sans-serif;
}
main { max-width: 1040px; margin: 0 auto; padding: 24px 20px 64px; }
.topbar {
  display: flex; align-items: center; justify-content: space-between;
  gap: 16px; padding: 14px 20px; background: #10131a; color: #fff;
}
.brand { font-weight: 700; letter-spacing: .2px; }
.version { opacity: .6; font-weight: 400; }
.switch button {
  background: transparent; color: #cfd6e4; border: 1px solid #39414f;
  padding: 5px 12px; border-radius: 999px; cursor: pointer; font-size: 13px;
}
.switch button.active { background: #fff; color: #10131a; border-color: #fff; }
h1 { font-size: 26px; margin: 18px 0 4px; }
h2 { font-size: 19px; margin: 32px 0 12px; }
h3 { font-size: 16px; margin: 12px 0 6px; }
h4 { font-size: 12px; text-transform: uppercase; letter-spacing: .6px; color: var(--muted); margin: 10px 0 4px; }
.subtitle { color: var(--muted); margin: 0 0 16px; }
.meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 12px; margin: 0; }
.meta dt { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .5px; }
.meta dd { margin: 2px 0 0; font-weight: 600; overflow-wrap: anywhere; word-break: break-word; }
.meta > div { min-width: 0; }
.cards { display: flex; flex-wrap: wrap; gap: 10px; margin: 20px 0 8px; }
.card {
  background: var(--panel); border: 1px solid var(--line); border-radius: 10px;
  padding: 10px 16px; min-width: 108px; display: flex; flex-direction: column;
}
.card .num { font-size: 22px; font-weight: 700; }
.card .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .5px; }
.card.sev-critical { border-left: 4px solid var(--critical); }
.card.sev-high { border-left: 4px solid var(--high); }
.card.sev-medium { border-left: 4px solid var(--medium); }
.card.sev-low { border-left: 4px solid var(--low); }
.card.sev-info { border-left: 4px solid var(--info); }
.verdict { font-weight: 600; }
.verdict.fail { color: var(--high); }
.verdict.pass { color: var(--pass); }
.finding {
  background: var(--panel); border: 1px solid var(--line); border-radius: 12px;
  padding: 14px 18px; margin: 14px 0;
}
.finding.sev-critical { border-left: 5px solid var(--critical); }
.finding.sev-high { border-left: 5px solid var(--high); }
.finding.sev-medium { border-left: 5px solid var(--medium); }
.finding.sev-low { border-left: 5px solid var(--low); }
.finding.sev-info { border-left: 5px solid var(--info); }
.chips { display: flex; flex-wrap: wrap; gap: 6px; }
.chip {
  font-size: 11px; text-transform: uppercase; letter-spacing: .5px;
  background: #eef1f6; color: #2b3340; border-radius: 999px; padding: 2px 9px;
}
.chip.severity { background: #10131a; color: #fff; }
.chip.loc { text-transform: none; letter-spacing: 0; }
.chip.mono, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.block { margin: 6px 0; }
.block p, .block div { margin: 0; }
.evidence pre {
  background: #0f1319; color: #e6edf3; padding: 10px 12px; border-radius: 8px;
  overflow-x: auto; font-size: 12.5px; margin: 4px 0 0;
}
.ref { font-size: 12px; color: var(--muted); word-break: break-all; }
.clean { color: var(--pass); font-weight: 600; }
table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 10px; }
th, td { text-align: start; padding: 8px 10px; border-bottom: 1px solid var(--line); font-size: 13px; vertical-align: top; }
th { font-size: 11px; text-transform: uppercase; letter-spacing: .5px; color: var(--muted); }
ul { padding-inline-start: 20px; }
footer { margin-top: 40px; padding-top: 14px; border-top: 1px solid var(--line); color: var(--muted); font-size: 12px; }
html[data-lang="en"] .lang-ar { display: none; }
html[data-lang="ar"] .lang-en { display: none; }
@media print {
  .topbar .switch { display: none; }
  body { background: #fff; }
  .finding { break-inside: avoid; }
}
''';
}
