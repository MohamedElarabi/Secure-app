import '../i18n/strings.dart';
import '../models/finding.dart';
import '../models/scan_result.dart';
import '../models/severity.dart';
import '../util/ansi.dart';
import 'reporter.dart';

/// Human readable table for the terminal.
class ConsoleReporter implements Reporter {
  ConsoleReporter(
      {this.useColor = true, this.width = 100, this.version = '0.1.0'});

  final bool useColor;
  final int width;
  final String version;

  @override
  String render(ScanResult result, L10n l10n) {
    final buffer = StringBuffer();
    final typeLabel = l10n.t(result.projectTypeKey);
    buffer.writeln(_paint('secure_app $version', Ansi.bold));
    buffer.writeln('${l10n.t('ui.cli.projectType')}: $typeLabel  '
        '(${l10n.t('ui.report.root')}: ${result.rootPath})');
    buffer.writeln();

    final problems = result.problems;
    if (problems.isEmpty) {
      buffer.writeln(_paint(l10n.t('ui.summary.clean'), Ansi.green));
    } else {
      _writeTable(buffer, problems, l10n);
    }

    if (result.notes.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(
          '${l10n.t('ui.report.notesTitle')} (${result.notes.length})',
          Ansi.dim));
      for (final note in result.notes) {
        final message = note.evidence ?? l10n.t('${note.messageKey}.title');
        final clipped = message.length > width - 40
            ? '${message.substring(0, width - 41)}…'
            : message;
        buffer.writeln('  ${note.ruleId}  ${note.location}  $clipped');
      }
    }

    if (result.protectionStatus.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(l10n.t('ui.report.protection'), Ansi.dim));
      for (final status in result.protectionStatus) {
        final label = l10n.t('PROTECT.AREA.${status.area}').padRight(12);
        final verdict = status.detected
            ? _paint(l10n.t('ui.protect.detected'), Ansi.green)
            : _paint(l10n.t('ui.protect.notDetected'), Ansi.yellow);
        final where = status.where == null
            ? (status.evidence == null ? '' : '  ${status.evidence}')
            : '  ${status.where}${status.evidence == null ? '' : '  ${status.evidence}'}';
        buffer.writeln('  $label $verdict$where');
      }
    }

    final deps = result.dependencies;
    if (deps != null && deps.packages.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(
          '${l10n.t('deps.report.heading')} '
          '(${deps.packages.length} ${l10n.t('deps.report.packages')}, '
          '${deps.totalVulnerabilities} ${l10n.t('deps.report.findings')})',
          Ansi.dim));
      for (final package in deps.packages.where((p) => p.hasFindings)) {
        for (final vuln in package.vulnerabilities) {
          final score =
              vuln.score == null ? '' : ' ${vuln.score!.toStringAsFixed(1)}';
          final fix =
              vuln.fixedVersion == null ? '' : '  -> ${vuln.fixedVersion}';
          buffer.writeln('  ✗ ${package.name} ${package.version}  '
              '${l10n.t('ui.severity.${vuln.severity.id}')}$score$fix  '
              '${vuln.id}');
        }
      }
      for (final package in deps.unreachable) {
        buffer.writeln(_paint(
            '  ? ${package.name} ${package.version}  '
            '${l10n.t('deps.unreachable.line')}',
            Ansi.yellow));
      }
    }

    if (result.muted.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(
          '${l10n.t('ui.report.mutedTitle')} (${result.muted.length})',
          Ansi.dim));
      for (final muted in result.muted) {
        final until = muted.until == null
            ? ''
            : ' ${l10n.t('ui.report.until')} ${_formatDate(muted.until!)}';
        buffer.writeln(
            '  ${muted.finding.ruleId}  ${muted.finding.location}$until');
      }
    }

    if (result.skipped.isNotEmpty) {
      buffer.writeln();
      buffer.writeln(_paint(
          '${l10n.t('ui.report.skippedTitle')} (${result.skipped.length})',
          Ansi.dim));
      for (final skipped in result.skipped) {
        final params = <String, String>{
          ...skipped.params,
          'type': l10n.t('project.type.${skipped.params['type'] ?? 'unknown'}'),
        };
        buffer.writeln(
            '  ${skipped.checkId}  ${l10n.t(skipped.reasonKey, params)}');
      }
    }

    buffer.writeln();
    final counts = <String, int>{};
    for (final finding in problems) {
      counts[finding.severity.id] = (counts[finding.severity.id] ?? 0) + 1;
    }
    final parts = <String>[];
    for (final severity in Severity.values.reversed) {
      if (severity == Severity.info) continue;
      final count = counts[severity.id] ?? 0;
      if (count == 0) continue;
      parts.add(_paint(
          '${l10n.t('ui.severity.${severity.id}')} $count', _color(severity)));
    }
    buffer.writeln('${l10n.t('ui.summary.total')}: ${result.total}'
        '${parts.isEmpty ? '' : '  (${parts.join(', ')})'}'
        '  ·  ${l10n.t('ui.summary.muted')}: ${result.muted.length}'
        '  ·  ${l10n.t('ui.summary.checksRun')}: ${result.checksRun.length}'
        '${result.notes.isEmpty ? '' : '  ·  ${l10n.t('ui.summary.notes')}: ${result.notes.length}'}');

    final failOn = result.failOn;
    final verdict = result.shouldFail
        ? _paint(l10n.t('ui.summary.failed'), Ansi.red + Ansi.bold)
        : _paint(l10n.t('ui.summary.passed'), Ansi.green + Ansi.bold);
    final threshold =
        failOn == null ? 'none' : l10n.t('ui.severity.${failOn.id}');
    buffer.write('${l10n.t('ui.summary.result')}: $verdict');
    if (failOn != null) {
      buffer.write('  (${l10n.t('ui.summary.failOn')} $threshold)');
    }
    buffer.writeln();
    return buffer.toString();
  }

  void _writeTable(StringBuffer buffer, List<Finding> findings, L10n l10n) {
    final header = <String>[
      l10n.t('ui.table.severity'),
      l10n.t('ui.table.check'),
      l10n.t('ui.table.masvs'),
      l10n.t('ui.table.location'),
      l10n.t('ui.table.message'),
    ];

    final rows = findings.map((finding) {
      return <String>[
        l10n.t('ui.severity.${finding.severity.id}'),
        finding.checkId,
        finding.masvs,
        finding.location,
        _message(finding, l10n),
      ];
    }).toList();

    final widths = <int>[
      _clamp(_maxColumn(header[0], rows, 0), 8, 10),
      _clamp(_maxColumn(header[1], rows, 1), 10, 12),
      _clamp(_maxColumn(header[2], rows, 2), 14, 16),
      _clamp(_maxColumn(header[3], rows, 3), 18, (width * 0.32).round()),
      0,
    ];
    final used =
        widths.take(4).fold<int>(0, (sum, value) => sum + value) + 4 * 2;
    widths[4] = width - used < 20 ? 20 : width - used;

    buffer.writeln(_row(header, widths, headerStyle: true));
    buffer.writeln('-' * width);
    for (var index = 0; index < rows.length; index++) {
      final finding = findings[index];
      final color = _color(finding.severity);
      final cells = List<String>.from(rows[index]);
      cells[0] = _paint(cells[0], color);
      buffer.writeln(_row(cells, widths));
    }
  }

  String _message(Finding finding, L10n l10n) {
    final text =
        l10n.t('${finding.messageKey}.title', finding.localizedParams(l10n));
    final count = int.tryParse(finding.params['count'] ?? '');
    if (count == null || count < 2) return text;
    final lines = finding.params['lines'];
    final where = lines == null ? '' : ' on lines $lines';
    return '$text (x$count$where)';
  }

  String _row(List<String> cells, List<int> widths,
      {bool headerStyle = false}) {
    final buffer = StringBuffer();
    for (var index = 0; index < cells.length; index++) {
      final cell = headerStyle ? _paint(cells[index], Ansi.bold) : cells[index];
      final padded = _pad(cell, widths[index]);
      buffer.write(padded);
      if (index < cells.length - 1) buffer.write('  ');
    }
    return buffer.toString().trimRight();
  }

  static String _pad(String text, int targetWidth) {
    final visible = Ansi.visibleLength(text);
    if (visible == targetWidth) return text;
    if (visible > targetWidth) {
      final plain = Ansi.strip(text);
      final cut = plain.length <= targetWidth - 1
          ? plain
          : '${plain.substring(0, targetWidth - 1)}…';
      return text.startsWith('\u001b') ? cut : cut;
    }
    return '$text${' ' * (targetWidth - visible)}';
  }

  static int _maxColumn(String header, List<List<String>> rows, int index) {
    var max = Ansi.visibleLength(header);
    for (final row in rows) {
      final length = Ansi.visibleLength(row[index]);
      if (length > max) max = length;
    }
    return max;
  }

  static int _clamp(int value, int min, int max) {
    if (value < min) return min;
    if (value > max) return max;
    return value;
  }

  String _paint(String text, String code) =>
      Ansi.paint(text, code, enabled: useColor);

  static String _color(Severity severity) => switch (severity) {
        Severity.critical => Ansi.magenta + Ansi.bold,
        Severity.high => Ansi.red,
        Severity.medium => Ansi.yellow,
        Severity.low => Ansi.blue,
        Severity.info => Ansi.grey,
      };

  static String _formatDate(DateTime date) =>
      '${date.year.toString().padLeft(4, '0')}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')}';
}
