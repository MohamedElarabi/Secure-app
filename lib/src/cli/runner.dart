import 'dart:convert';
import 'dart:io';

import 'package:args/args.dart';
import 'package:path/path.dart' as p;

import '../config/config.dart';
import '../deps/deps_console.dart';
import '../deps/deps_fixer.dart';
import '../deps/deps_html.dart';
import '../deps/deps_report.dart';
import '../deps/deps_scanner.dart';
import '../engine/project.dart';
import '../engine/registry.dart';
import '../engine/scan_context.dart';
import '../engine/scanner.dart';
import '../fix/fix_applier.dart';
import '../fix/fix_engine.dart';
import '../fix/fix_reporter.dart';
import '../i18n/strings.dart';
import '../models/severity.dart';
import '../net/osv_client.dart';
import '../net/release_client.dart';
import '../reporters/console_reporter.dart';
import '../reporters/html_reporter.dart';
import '../reporters/json_reporter.dart';
import '../runtime/process_runner.dart';
import '../runtime/runtime_engine.dart';
import '../runtime/runtime_reporter.dart';
import '../util/git_status.dart';

/// Exit codes, stable for CI.
class ExitCodes {
  const ExitCodes._();

  static const int ok = 0;
  static const int findings = 1;
  static const int usage = 2;

  /// `fix` refused to run because the git working tree is dirty.
  static const int refused = 3;

  /// `fix` could not write a file.
  static const int writeFailed = 4;

  /// `runtime` could not start: adb, a device or an APK was missing.
  static const int preflight = 5;

  /// `runtime` refused: a physical device would have been modified.
  static const int refusedRuntime = 3;
}

/// Command line entry point. Returns the process exit code.
class SecureAppCli {
  SecureAppCli({
    StringSink? output,
    StringSink? errorOutput,
    bool? colorEnabled,
    this.version = '0.4.0',
  })  : _out = output ?? stdout,
        _err = errorOutput ?? stderr,
        _colorEnabled = colorEnabled ?? _detectColor();

  final StringSink _out;
  final StringSink _err;
  final bool _colorEnabled;
  final String version;

  static const List<String> commands = <String>[
    'scan',
    'deps',
    'fix',
    'runtime',
    'init',
    'checks'
  ];

  Future<int> run(List<String> arguments) async {
    final args = _normalize(arguments);
    final parser = _buildParser();
    final ArgResults results;
    try {
      results = parser.parse(args);
    } on FormatException catch (error) {
      _err.writeln('${error.message}\n');
      _printUsage(parser);
      return ExitCodes.usage;
    }

    if (results['version'] == true) {
      _out.writeln('secure_app $version');
      return ExitCodes.ok;
    }
    if (results['help'] == true && results.command == null) {
      _printUsage(parser);
      return ExitCodes.ok;
    }

    final command = results.command;
    if (command == null) {
      _printUsage(parser);
      return ExitCodes.usage;
    }
    if (command['help'] == true) {
      _printCommandUsage(parser, command.name!);
      return ExitCodes.ok;
    }

    switch (command.name) {
      case 'deps':
        return _deps(command);
      case 'fix':
        return _fix(command);
      case 'runtime':
        return _runtime(command);
      case 'init':
        return _init(command);
      case 'checks':
        return _checks(command);
      case 'scan':
        return _scan(command);
      default:
        _err.writeln('Unknown command: ${command.name}');
        _printUsage(parser);
        return ExitCodes.usage;
    }
  }

  /// Treats `secure_app path` and `secure_app --offline` as `scan`.
  static List<String> _normalize(List<String> arguments) {
    if (arguments.isEmpty) return <String>['scan'];
    final first = arguments.first;
    if (commands.contains(first)) return arguments;
    if (first == '--help' || first == '-h' || first == '--version') {
      return arguments;
    }
    return <String>['scan', ...arguments];
  }

  ArgParser _buildParser() {
    final parser = ArgParser()
      ..addFlag('help', abbr: 'h', negatable: false, help: 'Show usage')
      ..addFlag('version', negatable: false, help: 'Show the version');

    final scan = parser.addCommand('scan');
    scan
      ..addOption('lang',
          abbr: 'l', allowed: <String>['en', 'ar'], help: 'Report language')
      ..addOption('format',
          abbr: 'f',
          allowed: <String>['console', 'json', 'html', 'all'],
          defaultsTo: 'console')
      ..addOption('output',
          abbr: 'o',
          help: 'Write the report to this path (a directory for --format all)')
      ..addOption('fail-on',
          help: 'Lowest severity that exits 1 (none disables)')
      ..addOption('config',
          abbr: 'c',
          help: 'Config file (default: secure_app.yaml in the project)')
      ..addOption('type',
          help: 'Force the project type (flutter, react-native)')
      ..addFlag('offline', negatable: false, help: 'Skip every network lookup')
      ..addMultiOption('pin',
          help:
              'Pin to check against the live server, host=PIN[,PIN]; repeat for more hosts')
      ..addFlag('no-color', negatable: false, help: 'Disable ANSI colors')
      ..addFlag('quiet',
          abbr: 'q', negatable: false, help: 'Only print the exit verdict')
      ..addFlag('help', abbr: 'h', negatable: false);

    final deps = parser.addCommand('deps');
    deps
      ..addOption('lang',
          abbr: 'l', allowed: <String>['en', 'ar'], help: 'Report language')
      ..addOption('format',
          abbr: 'f',
          allowed: <String>['console', 'json', 'html', 'all'],
          defaultsTo: 'all',
          help: 'console, json, html, or all (writes the report files)')
      ..addOption('output', abbr: 'o', help: 'Where to write the report files')
      ..addOption('fail-on',
          allowed: <String>['critical', 'high', 'medium', 'low', 'none'],
          defaultsTo: 'high',
          help: 'Exit 1 when an advisory is at or above this severity')
      ..addFlag('fix',
          negatable: false,
          help: 'Upgrade the affected packages, run the tests, keep or revert')
      ..addFlag('dry-run',
          negatable: false, help: 'With --fix: show the change, write nothing')
      ..addFlag('no-color', negatable: false, help: 'Disable ANSI colors')
      ..addFlag('help', abbr: 'h', negatable: false);

    final fix = parser.addCommand('fix');
    fix
      ..addOption('lang',
          abbr: 'l', allowed: <String>['en', 'ar'], help: 'Output language')
      ..addFlag('dry-run',
          negatable: false, help: 'Print the diff and write nothing (default)')
      ..addFlag('apply',
          negatable: false, help: 'Write the auto-fixable changes')
      ..addOption('only',
          help: 'Only this rule id, e.g. SA-ANDROID-ALLOW_BACKUP')
      ..addOption('category', help: 'Only this check id, e.g. SA-ANDROID')
      ..addFlag('force',
          negatable: false, help: 'Run even when the git working tree is dirty')
      ..addOption('config',
          abbr: 'c',
          help: 'Config file (default: secure_app.yaml in the project)')
      ..addOption('type',
          help: 'Force the project type (flutter, react-native)')
      ..addFlag('offline', negatable: false, help: 'Skip every network lookup')
      ..addMultiOption('pin',
          help:
              'Pin to check against the live server, host=PIN[,PIN]; repeat for more hosts')
      ..addFlag('no-color', negatable: false, help: 'Disable ANSI colors')
      ..addFlag('help', abbr: 'h', negatable: false);

    final runtime = parser.addCommand('runtime');
    runtime
      ..addOption('lang', abbr: 'l', allowed: <String>['en', 'ar'])
      ..addOption('device',
          help: 'adb serial to use (required when more than one is attached)')
      ..addOption('avd', help: 'Boot this AVD and use it')
      ..addOption('apk', help: 'APK to test (default: the newest build output)')
      ..addFlag('check', negatable: false, help: 'Run the preflight and stop')
      ..addFlag('dry-run',
          negatable: false, help: 'Print the command plan and touch no device')
      ..addFlag('allow-device',
          negatable: false,
          help: 'Allow the resigning check on a physical device')
      ..addFlag('proxy-pinning',
          negatable: false,
          help: 'Test pinning through mitmproxy, when it is installed')
      ..addOption('screen',
          help: 'Label the screen the screenshot check captures')
      ..addOption('proxy-host',
          help: 'Proxy host the emulator should use (default: 10.0.2.2)')
      ..addOption('proxy-port', help: 'Proxy port (default: 8080)')
      ..addFlag('frida',
          negatable: false,
          help:
              'Run the frida reaction check (needs a rooted emulator and a frida-server binary)')
      ..addOption('frida-server',
          help:
              'Path to the frida-server binary for the device ABI (default: frida-server on PATH)')
      ..addFlag('download',
          negatable: false,
          help:
              'With --frida: download the matching frida-server from GitHub and cache it in ~/.secure_app/frida')
      ..addOption('timeout',
          help: 'Seconds to watch the app after each action (default: 12)')
      ..addFlag('verbose',
          negatable: false, help: 'Print every command the run issues')
      ..addFlag('no-color', negatable: false, help: 'Disable ANSI colors')
      ..addFlag('help', abbr: 'h', negatable: false);

    final init = parser.addCommand('init');
    init
      ..addFlag('force',
          abbr: 'f', negatable: false, help: 'Overwrite an existing file')
      ..addFlag('help', abbr: 'h', negatable: false);
    init.addOption('path',
        abbr: 'p',
        help: 'Directory to write into (default: current directory)');

    final checks = parser.addCommand('checks');
    checks
      ..addOption('lang', abbr: 'l', allowed: <String>['en', 'ar'])
      ..addFlag('help', abbr: 'h', negatable: false);

    return parser;
  }

  /// `secure_app deps`: what the resolved packages are known to be vulnerable
  /// to, explained, with the fix named.
  Future<int> _deps(ArgResults command) async {
    final path = command.rest.isEmpty ? '.' : command.rest.first;
    final rootPath = p.normalize(p.absolute(path));
    if (!Directory(rootPath).existsSync()) {
      _err.writeln('Not a directory: $rootPath');
      return ExitCodes.usage;
    }

    final l10n =
        L10n.tryCreate(command['lang'] as String?) ?? L10n.fromEnvironment();
    final format = command['format'] as String? ?? 'all';
    final useColor = _colorEnabled && command['no-color'] != true;
    final outputOption = command['output'] as String?;
    final outputDir =
        outputOption == null ? rootPath : p.normalize(p.absolute(outputOption));

    final rawFailOn = (command['fail-on'] as String? ?? 'high').toLowerCase();
    Severity? failOn;
    if (rawFailOn != 'none') {
      failOn = Severity.tryParse(rawFailOn);
      if (failOn == null) {
        _err.writeln('Unknown --fail-on "$rawFailOn".');
        return ExitCodes.usage;
      }
    }

    final client = HttpOsvClient();
    final DepsReport report;
    try {
      report = await DepsScanner(client: client, toolVersion: version)
          .scanDirectory(rootPath);
    } finally {
      client.close();
    }

    if (report.isEmpty) {
      _out.writeln(l10n.t('deps.cli.nolock'));
      return ExitCodes.ok;
    }

    final written = <File>[];
    if (format == 'json') {
      final json = JsonEncoder.withIndent('  ').convert(report.toJson());
      _out.writeln(json);
      written
          .add(_writeFile(p.join(outputDir, 'dependencies-report.json'), json));
    } else {
      if (format == 'console' || format == 'all') {
        _out.write(DepsConsole(useColor: useColor, version: version)
            .render(report, l10n));
      }
      if (format == 'html' || format == 'all') {
        final html = DepsHtml(version: version);
        for (final language in L10n.supportedLanguages) {
          final target = L10n(language);
          written.add(_writeFile(
            p.join(outputDir, 'dependencies-report.$language.html'),
            html.render(report, target),
          ));
        }
      }
      if (format == 'all') {
        written.add(_writeFile(
          p.join(outputDir, 'dependencies-report.json'),
          JsonEncoder.withIndent('  ').convert(report.toJson()),
        ));
      }
      if (written.isNotEmpty) {
        _out.writeln();
        _out.writeln(l10n.t('deps.cli.written'));
        for (final file in written) {
          _out.writeln('  ${p.relative(file.path, from: rootPath)}');
        }
      }
    }

    if (command['fix'] == true) {
      await _fixDependencies(
        report: report,
        rootPath: rootPath,
        l10n: l10n,
        dryRun: command['dry-run'] == true,
      );
    }

    if (failOn == null) return ExitCodes.ok;
    return report.hasAtLeast(failOn) ? ExitCodes.findings : ExitCodes.ok;
  }

  Future<void> _fixDependencies({
    required DepsReport report,
    required String rootPath,
    required L10n l10n,
    required bool dryRun,
  }) async {
    final targets = <DepsFinding>[
      for (final package in report.packages)
        for (final vulnerability in package.vulnerabilities)
          if (vulnerability.fixedVersion != null)
            DepsFinding(package: package, vulnerability: vulnerability),
    ];
    if (targets.isEmpty) {
      _out.writeln();
      _out.writeln(l10n.t('deps.cli.nofix'));
      return;
    }
    // Worst first, and one attempt per package.
    targets.sort((a, b) => b.vulnerability.severity.index
        .compareTo(a.vulnerability.severity.index));
    final seen = <String>{};
    final fixer = DepsFixer();
    for (final target in targets) {
      if (!seen.add(target.package.name)) continue;
      _out.writeln();
      _out.writeln('${target.package.name} ${target.package.version} '
          '-> ${target.vulnerability.fixedVersion}');
      final result = await fixer.fix(
        rootPath: rootPath,
        package: target.package.name,
        resolvedVersion: target.package.version,
        fixedVersion: target.vulnerability.fixedVersion!,
        dryRun: dryRun,
      );
      _out.writeln(_describeFix(result, l10n));
    }
  }

  String _describeFix(DepsFixResult result, L10n l10n) {
    final buffer = StringBuffer();
    if (result.major) buffer.writeln('  ${l10n.t('deps.cli.major')}');
    switch (result.failureKind) {
      case DepsFixFailure.transitive:
        buffer.writeln('  ${l10n.t('deps.cli.transitive')}');
        return buffer.toString().trimRight();
      case DepsFixFailure.resolve:
        buffer.writeln('  ${l10n.t('deps.cli.reverted.resolve')}');
      case DepsFixFailure.tests:
        buffer.writeln('  ${l10n.t('deps.cli.reverted.tests')}');
      case DepsFixFailure.none:
        break;
    }
    if (result.applied) {
      buffer.writeln('  ${l10n.t('deps.cli.applied')}');
    } else if (result.diff.isNotEmpty) {
      buffer.writeln('  ${l10n.t('deps.cli.dryrun')}');
    }
    if (result.diff.isNotEmpty) buffer.writeln(result.diff.trimRight());
    if (result.failure != null && result.failure!.isNotEmpty) {
      buffer.writeln('  ${result.failure}');
    }
    return buffer.toString().trimRight();
  }

  Future<int> _scan(ArgResults command) async {
    final path = command.rest.isEmpty ? '.' : command.rest.first;
    final rootPath = p.normalize(p.absolute(path));
    if (!Directory(rootPath).existsSync()) {
      _err.writeln('Not a directory: $rootPath');
      return ExitCodes.usage;
    }

    final l10n =
        L10n.tryCreate(command['lang'] as String?) ?? L10n.fromEnvironment();

    final ProjectType? forcedType;
    final rawType = command['type'] as String?;
    if (rawType != null) {
      final parsed = ProjectType.tryParse(rawType);
      if (parsed == null || parsed == ProjectType.unknown) {
        _err.writeln('Unknown --type "$rawType". Use flutter or react-native.');
        return ExitCodes.usage;
      }
      forcedType = parsed;
    } else {
      forcedType = null;
    }

    Config config;
    try {
      final configPath = command['config'] as String?;
      if (configPath != null) {
        final file = File(p.absolute(configPath));
        if (!file.existsSync()) {
          _err.writeln('Config file not found: ${file.path}');
          return ExitCodes.usage;
        }
        config = Config.parse(file.readAsStringSync(), sourcePath: file.path);
      } else {
        config = Config.loadFromDirectory(rootPath);
      }
    } on ConfigException catch (error) {
      _err.writeln('${l10n.t('ui.cli.error')}: $error');
      return ExitCodes.usage;
    }

    final rawFailOn = command['fail-on'] as String?;
    if (rawFailOn != null) {
      final text = rawFailOn.trim().toLowerCase();
      final severity = Severity.tryParse(text);
      if (severity == null && text != 'none') {
        _err.writeln(
            'Unknown --fail-on "$rawFailOn". Use critical, high, medium, low, info or none.');
        return ExitCodes.usage;
      }
      config = severity == null
          ? config.copyWith(clearFailOn: true)
          : config.copyWith(failOn: severity);
    }

    final offline = (command['offline'] as bool? ?? false) || config.offline;
    if (offline) config = config.copyWith(offline: true);

    final rawPins = command['pin'] as List<String>? ?? const <String>[];
    if (rawPins.isNotEmpty) {
      final pins = <String, List<String>>{...config.pins};
      for (final raw in rawPins) {
        final parsed = Config.parsePinArgument(raw);
        if (parsed == null) {
          _err.writeln('Unknown --pin "$raw". Use --pin host=PIN[,PIN].');
          return ExitCodes.usage;
        }
        pins.putIfAbsent(parsed.$1, () => <String>[]).addAll(parsed.$2);
      }
      config = config.copyWith(pins: pins);
    }

    HttpOsvClient? osv;
    HttpReleaseClient? releases;
    if (!offline) {
      osv = HttpOsvClient();
      releases = HttpReleaseClient();
    }

    try {
      final context = ScanContext.create(
        rootPath,
        config: config,
        forcedType: forcedType,
        osv: osv,
        releases: releases,
      );
      var result = await ScanEngine(config: config).scan(context);
      // The dependency section is its own report, with its own count. It runs
      // on the same OSV client the dependency check already used, so the
      // advisory details are cached and only the batch query is repeated.
      if (!offline && osv != null) {
        final dependencies =
            await DepsScanner(client: osv, toolVersion: version)
                .scanDirectory(rootPath, now: result.finishedAt);
        result = result.withDependencies(dependencies);
      }
      final format = command['format'] as String? ?? 'console';
      final outputPath = command['output'] as String?;
      final quiet = command['quiet'] as bool? ?? false;

      if (offline && !quiet) _err.writeln(l10n.t('ui.cli.offline'));
      if (!quiet && format != 'console') {
        // Keep stdout clean for --format json so it can be piped.
        _err.writeln(
            '${l10n.t('ui.cli.projectType')}: ${l10n.t(result.projectTypeKey)} '
            '(${result.projectEvidence})');
      }

      switch (format) {
        case 'console':
          _out.write(ConsoleReporter(
            useColor: _colorEnabled && !(command['no-color'] as bool? ?? false),
            width: _terminalWidth(),
            version: version,
          ).render(result, l10n));
        case 'json':
          final json = JsonReporter(version: version).render(result, l10n);
          if (outputPath == null) {
            _out.writeln(json);
          } else {
            final file = _writeFile(outputPath, json);
            _out.writeln('${l10n.t('ui.cli.wrote')}: ${file.path}');
          }
        case 'html':
          final html = HtmlReporter(version: version).render(result, l10n);
          final file = _writeFile(
            outputPath ??
                p.join(rootPath, config.reportDir, 'secure_app_report.html'),
            html,
          );
          _out.writeln('${l10n.t('ui.cli.wrote')}: ${file.path}');
        case 'all':
          final directory = outputPath ?? p.join(rootPath, config.reportDir);
          Directory(directory).createSync(recursive: true);
          final htmlFile = _writeFile(
              p.join(directory, 'secure_app_report.html'),
              HtmlReporter(version: version).render(result, l10n));
          final jsonFile = _writeFile(
              p.join(directory, 'secure_app_report.json'),
              JsonReporter(version: version).render(result, l10n));
          _out.write(ConsoleReporter(
            useColor: _colorEnabled && !(command['no-color'] as bool? ?? false),
            width: _terminalWidth(),
            version: version,
          ).render(result, l10n));
          _out.writeln('${l10n.t('ui.cli.wrote')}: ${htmlFile.path}');
          _out.writeln('${l10n.t('ui.cli.wrote')}: ${jsonFile.path}');
      }

      return result.exitCode;
    } finally {
      osv?.close();
      releases?.close();
    }
  }

  Future<int> _fix(ArgResults command) async {
    final l10n =
        L10n.tryCreate(command['lang'] as String?) ?? L10n.fromEnvironment();
    final path = command.rest.isEmpty ? '.' : command.rest.first;
    final rootPath = p.normalize(p.absolute(path));
    if (!Directory(rootPath).existsSync()) {
      _err.writeln('Not a directory: $rootPath');
      return ExitCodes.usage;
    }

    final apply = command['apply'] as bool? ?? false;
    final dryRunFlag = command['dry-run'] as bool? ?? false;
    if (apply && dryRunFlag) {
      _err.writeln(
          '${l10n.t('ui.cli.error')}: --dry-run and --apply cannot be used together');
      return ExitCodes.usage;
    }
    final force = command['force'] as bool? ?? false;
    final onlyRule = (command['only'] as String?)?.trim();
    final onlyCategory = (command['category'] as String?)?.trim();

    Config config;
    try {
      final configPath = command['config'] as String?;
      if (configPath != null) {
        final file = File(p.absolute(configPath));
        if (!file.existsSync()) {
          _err.writeln('Config file not found: ${file.path}');
          return ExitCodes.usage;
        }
        config = Config.parse(file.readAsStringSync(), sourcePath: file.path);
      } else {
        config = Config.loadFromDirectory(rootPath);
      }
    } on ConfigException catch (error) {
      _err.writeln('${l10n.t('ui.cli.error')}: $error');
      return ExitCodes.usage;
    }

    final offline = (command['offline'] as bool? ?? false) || config.offline;
    if (offline) config = config.copyWith(offline: true);

    final git = GitStatus.read(rootPath);
    if (apply && git.isDirty && !force) {
      final shown = git.dirtyPaths.take(5).join(', ');
      final more = git.dirtyPaths.length > 5 ? ' …' : '';
      _err.writeln(l10n.t('ui.fix.safetyDirty', <String, String>{
        'count': '${git.dirtyPaths.length}',
        'paths': '$shown$more',
      }));
      _err.writeln(l10n.t('ui.fix.safetyDirtyHint'));
      return ExitCodes.refused;
    }

    final String gitSummary;
    if (!git.isRepository) {
      gitSummary = git.error == null
          ? l10n.t('ui.fix.safetyNotRepo')
          : l10n.t('ui.fix.safetyNoGit');
    } else if (git.isClean) {
      gitSummary = l10n.t(
          'ui.fix.safetyClean', <String, String>{'root': git.root ?? rootPath});
    } else {
      final shown = git.dirtyPaths.take(5).join(', ');
      gitSummary = l10n.t('ui.fix.safetyDirtySummary', <String, String>{
        'count': '${git.dirtyPaths.length}',
        'paths': shown,
      });
    }

    HttpOsvClient? osv;
    HttpReleaseClient? releases;
    if (!offline) {
      osv = HttpOsvClient();
      releases = HttpReleaseClient();
    }

    try {
      final ProjectType? forcedType;
      final rawType = command['type'] as String?;
      if (rawType != null) {
        final parsed = ProjectType.tryParse(rawType);
        if (parsed == null || parsed == ProjectType.unknown) {
          _err.writeln(
              'Unknown --type "$rawType". Use flutter or react-native.');
          return ExitCodes.usage;
        }
        forcedType = parsed;
      } else {
        forcedType = null;
      }

      final context = ScanContext.create(
        rootPath,
        config: config,
        forcedType: forcedType,
        osv: osv,
        releases: releases,
      );
      var plan = await FixEngine(config: config).plan(
        context,
        onlyRule: onlyRule,
        onlyCategory: onlyCategory,
      );

      if (apply) {
        try {
          final written = FixApplier.apply(plan);
          plan = plan.appliedWith(written);
        } on FileSystemException catch (error) {
          _err.writeln(
              '${l10n.t('ui.cli.error')}: ${error.message} (${error.path})');
          return ExitCodes.writeFailed;
        }
      }

      _out.write(FixReporter(
        useColor: _colorEnabled && !(command['no-color'] as bool? ?? false),
        width: _terminalWidth(),
        version: version,
        dryRun: !apply,
        gitSummary: gitSummary,
        onlyRule: onlyRule,
        onlyCategory: onlyCategory,
      ).render(plan, l10n));

      // 1 means work is left for a human, the same way scan exits 1 when a
      // finding is at or above the threshold.
      return plan.manualCount == 0 && plan.patchCount == 0
          ? ExitCodes.ok
          : ExitCodes.findings;
    } finally {
      osv?.close();
      releases?.close();
    }
  }

  Future<int> _runtime(ArgResults command) async {
    final l10n =
        L10n.tryCreate(command['lang'] as String?) ?? L10n.fromEnvironment();
    final path = command.rest.isEmpty ? '.' : command.rest.first;
    final rootPath = p.normalize(p.absolute(path));
    if (!Directory(rootPath).existsSync()) {
      _err.writeln('Not a directory: $rootPath');
      return ExitCodes.usage;
    }

    final dryRun = command['dry-run'] as bool? ?? false;
    final checkOnly = command['check'] as bool? ?? false;
    if (dryRun && checkOnly) {
      _err.writeln(
          '${l10n.t('ui.cli.error')}: --check needs a device and --dry-run touches none');
      return ExitCodes.usage;
    }

    final rawTimeout = command['timeout'] as String?;
    var launchTimeout = const Duration(seconds: 12);
    if (rawTimeout != null) {
      final seconds = int.tryParse(rawTimeout);
      if (seconds == null || seconds < 1 || seconds > 600) {
        _err.writeln(
            '${l10n.t('ui.cli.error')}: --timeout must be between 1 and 600 seconds');
        return ExitCodes.usage;
      }
      launchTimeout = Duration(seconds: seconds);
    }
    final proxyPort =
        int.tryParse(command['proxy-port'] as String? ?? '') ?? 8080;

    final verbose = command['verbose'] as bool? ?? false;
    final ProcessRunner runner = dryRun
        ? RecordingProcessRunner()
        : SystemProcessRunner(
            verbose: verbose,
            onCommand: (line) {
              if (verbose) _err.writeln('+ $line');
            },
          );

    final engine = RuntimeEngine(runner: runner);
    final options = RuntimeOptions(
      projectRoot: rootPath,
      device: command['device'] as String?,
      avd: command['avd'] as String?,
      apk: command['apk'] as String?,
      checkOnly: checkOnly,
      dryRun: dryRun,
      allowDevice: command['allow-device'] as bool? ?? false,
      verbose: verbose,
      proxyPinning: command['proxy-pinning'] as bool? ?? false,
      frida: command['frida'] as bool? ?? false,
      fridaServerPath: command['frida-server'] as String?,
      fridaDownload: command['download'] as bool? ?? false,
      screen: command['screen'] as String?,
      proxyHost: command['proxy-host'] as String? ?? '10.0.2.2',
      proxyPort: proxyPort,
      launchTimeout: launchTimeout,
    );

    final report = await engine.run(options);
    _out.write(RuntimeReporter(
      useColor: _colorEnabled && !(command['no-color'] as bool? ?? false),
      version: version,
      verbose: verbose,
    ).render(report, l10n));

    if (!report.preflight.ok) return ExitCodes.preflight;
    if (checkOnly) return ExitCodes.ok;
    return report.exitCode;
  }

  int _init(ArgResults command) {
    final l10n = L10n.fromEnvironment();
    final directory = p.absolute(command['path'] as String? ?? '.');
    final file = File(p.join(directory, Config.fileName));
    if (file.existsSync() && !(command['force'] as bool? ?? false)) {
      _out.writeln(l10n.t('ui.cli.configExists'));
      return ExitCodes.usage;
    }
    file.parent.createSync(recursive: true);
    file.writeAsStringSync(Config.toYaml());
    _out.writeln('${l10n.t('ui.cli.configCreated')}: ${file.path}');
    return ExitCodes.ok;
  }

  int _checks(ArgResults command) {
    final l10n =
        L10n.tryCreate(command['lang'] as String?) ?? L10n.fromEnvironment();
    _out.writeln(l10n.t('ui.checks.title'));
    for (final check in defaultChecks()) {
      final types =
          check.supportedTypes.map((type) => l10n.t(type.labelKey)).join(', ');
      _out.writeln();
      _out.writeln('  ${check.id}  ${l10n.t(check.titleKey)}');
      _out.writeln('    $types');
      _out.writeln(
          '    ${l10n.t('ui.checks.rules')}: ${check.ruleIds.join(', ')}');
    }
    return ExitCodes.ok;
  }

  void _printUsage(ArgParser parser) {
    final l10n = L10n.fromEnvironment();
    _out.writeln('secure_app $version');
    _out.writeln(
        'Static security scanner for Flutter and React Native projects.');
    _out.writeln();
    _out.writeln('Usage: secure_app <command> [options]');
    _out.writeln('       secure_app [path] [options]   (same as scan)');
    _out.writeln();
    _out.writeln('Commands:');
    _out.writeln('  scan    ${l10n.t('ui.cli.commandScan')}');
    _out.writeln('  deps    ${l10n.t('ui.cli.commandDeps')}');
    _out.writeln('  fix     ${l10n.t('ui.cli.commandFix')}');
    _out.writeln('  runtime ${l10n.t('ui.cli.commandRuntime')}');
    _out.writeln('  init    ${l10n.t('ui.cli.commandInit')}');
    _out.writeln('  checks  ${l10n.t('ui.cli.commandChecks')}');
    _out.writeln();
    _out.writeln(parser.usage);
    _out.writeln();
    _out.writeln('Examples:');
    _out.writeln('  secure_app scan . --format html');
    _out.writeln('  secure_app . --format all --lang ar');
    _out.writeln('  secure_app scan . --offline --fail-on medium');
    _out.writeln('  secure_app deps . --fix');
    _out.writeln('  secure_app fix . --dry-run');
    _out.writeln('  secure_app runtime . --check');
    _out.writeln('  secure_app init');
  }

  void _printCommandUsage(ArgParser parser, String name) {
    final command = parser.commands[name];
    if (command == null) return;
    _out.writeln('Usage: secure_app $name [options]');
    _out.writeln(command.usage);
  }

  File _writeFile(String path, String contents) {
    final file = File(p.absolute(path));
    file.parent.createSync(recursive: true);
    file.writeAsStringSync(contents);
    return file;
  }

  static bool _detectColor() {
    if (Platform.environment['NO_COLOR'] != null) return false;
    try {
      return stdout.supportsAnsiEscapes;
    } on StdoutException {
      return false;
    }
  }

  static int _terminalWidth() {
    try {
      final columns = stdout.terminalColumns;
      return columns < 60 ? 120 : columns;
    } on StdoutException {
      return 120;
    }
  }
}
