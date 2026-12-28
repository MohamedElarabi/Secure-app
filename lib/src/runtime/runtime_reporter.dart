import '../i18n/strings.dart';
import '../util/ansi.dart';
import 'runtime_engine.dart';
import 'verdict.dart';

/// Renders a runtime run for the terminal.
class RuntimeReporter {
  RuntimeReporter(
      {this.useColor = true, this.version = '0.4.1', this.verbose = false});

  final bool useColor;
  final String version;
  final bool verbose;

  String render(RuntimeReport report, L10n l10n) {
    final buffer = StringBuffer();
    buffer.writeln(_paint('secure_app $version', Ansi.bold));
    buffer.writeln(
        '${l10n.t('ui.rt.title')}: ${report.preflight.package.package}');

    final preflight = report.preflight;
    if (preflight.selectedSerial != null) {
      buffer.writeln('${l10n.t('ui.rt.device')}: ${preflight.selectedSerial}'
          '${preflight.isEmulator ? ' (${l10n.t('ui.rt.emulator')})' : ' (${l10n.t('ui.rt.physical')})'}');
    }
    if (preflight.apk.path.isNotEmpty) {
      buffer.writeln(
          '${l10n.t('ui.rt.apk')}: ${preflight.apk.path} (${preflight.apk.source})');
    }
    if (preflight.package.isKnown) {
      buffer.writeln(
          '${l10n.t('ui.rt.component')}: ${preflight.package.launchComponent} (${preflight.package.source})');
    }
    final environment = report.environment;
    if (environment != null) {
      buffer.writeln();
      buffer.writeln(_paint(l10n.t('ui.rt.environment'), Ansi.bold));
      buffer.writeln('  VPN: ${environment.vpnLabel}'
          '${environment.signals.isEmpty ? '' : '  (${environment.signals.join(', ')})'}'
          '${environment.unavailable.isEmpty ? '' : '  ${environment.unavailable.join('; ')}'}');
      buffer.writeln('  ${l10n.t('ui.rt.environmentNote')}');
    }

    for (final note in preflight.notes) {
      buffer.writeln(_paint('  $note', Ansi.dim));
    }

    if (!preflight.ok) {
      buffer.writeln();
      buffer.writeln(
          _paint(l10n.t('ui.rt.preflightFailed'), Ansi.red + Ansi.bold));
      for (final problem in preflight.problems) {
        buffer.writeln('  - $problem');
      }
      return buffer.toString();
    }

    if (report.dryRun) {
      buffer.writeln();
      buffer.writeln(_paint(l10n.t('ui.rt.dryRun'), Ansi.yellow + Ansi.bold));
      buffer.writeln(l10n.t('ui.rt.dryRunNote'));
    }

    buffer.writeln();
    if (report.results.isEmpty) {
      buffer.writeln(_paint(l10n.t('ui.rt.checkOnly'), Ansi.green));
      return buffer.toString();
    }

    for (final result in report.results) {
      final verdict = l10n.t('rt.verdict.${result.verdict.id}');
      final name = l10n.t('rt.check.${result.id}');
      buffer.writeln('${_paint(name.padRight(26), Ansi.bold)} '
          '${_paint(verdict.padRight(14), _color(result.verdict))} '
          '${_duration(result.duration)}');
      final note = result.noteKey;
      if (note != null) {
        buffer.writeln('  ${l10n.t(note, result.params)}');
      }
      if (result.evidence.isNotEmpty) {
        buffer.writeln(_paint('  ${l10n.t('ui.rt.evidence')}:', Ansi.dim));
        for (final line in result.evidence) {
          buffer.writeln('    $line');
        }
      }
      buffer.writeln();
    }

    if (report.dryRun && report.commands.isNotEmpty) {
      buffer.writeln(_paint(
          '${l10n.t('ui.rt.plan')} (${report.commands.length})', Ansi.bold));
      for (var index = 0; index < report.commands.length; index++) {
        buffer.writeln(
            '  ${(index + 1).toString().padLeft(2)}. ${report.commands[index]}');
      }
      buffer.writeln();
    }

    final parts = <String>[
      '${l10n.t('rt.verdict.reacted')} ${report.count(Verdict.reacted)}',
      '${l10n.t('rt.verdict.no-reaction')} ${report.count(Verdict.noReaction)}',
      '${l10n.t('rt.verdict.inconclusive')} ${report.count(Verdict.inconclusive)}',
      '${l10n.t('rt.verdict.skipped')} ${report.count(Verdict.skipped)}',
    ];
    buffer.writeln('${l10n.t('ui.rt.summary')}: ${parts.join('  ·  ')}');

    final failed = report.count(Verdict.noReaction) > 0;
    buffer.writeln('${l10n.t('ui.summary.result')}: '
        '${failed ? _paint(l10n.t('ui.rt.heldBack'), Ansi.red + Ansi.bold) : _paint(l10n.t('ui.rt.noFinding'), Ansi.green + Ansi.bold)}');
    buffer.writeln(_paint('  ${l10n.t('ui.rt.honesty')}', Ansi.dim));
    return buffer.toString();
  }

  String _duration(Duration duration) => duration.inMilliseconds < 1000
      ? '${duration.inMilliseconds}ms'
      : '${(duration.inMilliseconds / 1000).toStringAsFixed(1)}s';

  String _paint(String text, String code) =>
      Ansi.paint(text, code, enabled: useColor);

  static String _color(Verdict verdict) => switch (verdict) {
        Verdict.reacted => Ansi.green,
        Verdict.noReaction => Ansi.red,
        Verdict.inconclusive => Ansi.yellow,
        Verdict.skipped => Ansi.grey,
      };
}
