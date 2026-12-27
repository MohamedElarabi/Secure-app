import 'dart:io';

import 'package:path/path.dart' as p;

import 'adb.dart';
import 'apk.dart';
import 'checks.dart';
import 'environment.dart';
import 'frida_download.dart';
import 'process_runner.dart';
import 'verdict.dart';

/// What the caller asked for.
class RuntimeOptions {
  const RuntimeOptions({
    required this.projectRoot,
    this.device,
    this.avd,
    this.apk,
    this.checkOnly = false,
    this.dryRun = false,
    this.allowDevice = false,
    this.verbose = false,
    this.proxyPinning = false,
    this.frida = false,
    this.fridaServerPath,
    this.fridaDownload = false,
    this.fridaFetcher,
    this.fridaCacheDir,
    this.screen,
    this.proxyHost = '10.0.2.2',
    this.proxyPort = 8080,
    this.launchTimeout = const Duration(seconds: 12),
  });

  final String projectRoot;
  final String? device;
  final String? avd;
  final String? apk;
  final bool checkOnly;
  final bool dryRun;
  final bool allowDevice;
  final bool verbose;
  final bool proxyPinning;
  final bool frida;
  final String? fridaServerPath;
  final bool fridaDownload;

  /// Injected in tests so a download never touches the network.
  final FridaFetcher? fridaFetcher;

  /// Overrides the frida-server cache directory.
  final String? fridaCacheDir;
  final String? screen;
  final String proxyHost;
  final int proxyPort;
  final Duration launchTimeout;
}

/// What the preflight found. Problems mean the run cannot start; notes mean it
/// can, with something worth saying first.
class Preflight {
  Preflight({
    required this.adbFound,
    this.adbVersion,
    required this.devices,
    this.selectedSerial,
    this.isEmulator = false,
    required this.apk,
    required this.package,
    required this.problems,
    required this.notes,
  });

  final bool adbFound;
  final String? adbVersion;
  final List<AdbDevice> devices;
  final String? selectedSerial;
  final bool isEmulator;
  final ApkInfo apk;
  final PackageInfo package;
  final List<String> problems;
  final List<String> notes;

  bool get ok => problems.isEmpty;
}

/// The whole runtime run.
class RuntimeReport {
  RuntimeReport({
    required this.preflight,
    required this.results,
    required this.startedAt,
    required this.finishedAt,
    required this.dryRun,
    required this.commands,
    this.environment,
  });

  final Preflight preflight;
  final List<CheckResult> results;
  final DateTime startedAt;
  final DateTime finishedAt;
  final bool dryRun;

  /// Every command the run issued, in order. This is the `--dry-run` plan.
  final List<String> commands;

  /// Facts about the device, not verdicts about the app.
  final RuntimeEnvironment? environment;

  int count(Verdict verdict) =>
      results.where((result) => result.verdict == verdict).length;

  /// 1 when a protection did not hold, 0 when everything reacted or could not
  /// be concluded.
  int get exitCode => count(Verdict.noReaction) > 0 ? 1 : 0;
}

/// Drives a device through the runtime checks.
///
/// Every device and tool call goes through [ProcessRunner], so the whole flow
/// runs against a fake in tests and against a recorder in `--dry-run`.
class RuntimeEngine {
  RuntimeEngine({
    required this.runner,
    List<RuntimeCheck>? checks,
    this.onCommand,
  }) : checks = checks ?? defaultRuntimeChecks();

  final ProcessRunner runner;
  final List<RuntimeCheck> checks;
  final void Function(String command)? onCommand;

  Future<Preflight> preflight(RuntimeOptions options) async {
    final problems = <String>[];
    final notes = <String>[];

    final adb = Adb(runner);
    final version = await adb.version();
    final adbFound = version.ok;
    if (!adbFound) {
      problems.add(
          'adb is not on PATH: install the Android SDK platform tools and put adb on PATH');
    }

    var devices = <AdbDevice>[];
    if (adbFound) {
      final listing = await adb.devices();
      devices = Adb.parseDevices(listing.stdout);
    }
    final usable = devices.where((device) => device.isUsable).toList();

    String? serial = options.device;
    if (serial != null && !usable.any((device) => device.serial == serial)) {
      problems.add(
          '--device $serial is not attached (attached: ${usable.map((d) => d.serial).join(", ")})');
      serial = null;
    }
    if (serial == null && options.avd != null && adbFound) {
      notes.add('an AVD will be booted: ${options.avd}');
    } else if (serial == null) {
      if (usable.length == 1) {
        serial = usable.single.serial;
        notes.add('one device attached, using $serial');
      } else if (usable.isEmpty) {
        problems.add(
            'no device is attached: connect a phone, start an emulator, or pass --avd');
      } else {
        problems.add(
            'more than one device is attached (${usable.map((d) => d.serial).join(', ')}): pass --device <serial>');
      }
    }

    final apk =
        ApkResolver.discover(options.projectRoot, explicitPath: options.apk);
    if (!apk.exists) {
      problems.add(apk.source == '--apk'
          ? 'the APK at ${apk.path} does not exist'
          : 'no APK found: build the app or pass --apk <file>');
    }

    final package = await ApkResolver.resolve(
      options.projectRoot,
      apk.exists ? apk.path : null,
      (tool, args) async {
        final result =
            await runner.run(tool, args, timeout: const Duration(seconds: 30));
        return result.ok ? result.stdout : null;
      },
    );
    if (!package.isKnown) {
      problems.add(
          'could not read the package name: pass --apk, or check android/app/build.gradle');
    }

    var isEmulator = serial?.startsWith('emulator-') ?? false;
    if (serial != null && adbFound && !isEmulator) {
      final qemu = await Adb(runner, serial: serial).prop('ro.kernel.qemu');
      isEmulator = qemu.stdout.trim() == '1';
    }

    if (options.dryRun) {
      // A dry run touches nothing, so a missing tool or device is worth saying
      // out loud but must not stop the plan from being printed.
      notes.addAll(
          problems.map((problem) => 'a real run would stop here: $problem'));
      problems.clear();
      serial ??= '<device>';
      // The plan is for an emulator, which is the only device this tool will
      // root or resign on by default.
      isEmulator = true;
    }

    return Preflight(
      adbFound: adbFound,
      adbVersion: version.ok ? version.stdout.split('\n').first.trim() : null,
      devices: devices,
      selectedSerial: serial,
      isEmulator: isEmulator,
      apk: apk,
      package: package,
      problems: problems,
      notes: notes,
    );
  }

  Future<RuntimeReport> run(RuntimeOptions options) async {
    final started = DateTime.now();
    final preflightResult = await preflight(options);
    final commands = <String>[];

    if (!preflightResult.ok) {
      return RuntimeReport(
        preflight: preflightResult,
        results: const <CheckResult>[],
        startedAt: started,
        finishedAt: DateTime.now(),
        dryRun: options.dryRun,
        commands: commands,
      );
    }

    final adb = Adb(runner, serial: preflightResult.selectedSerial);
    final context = RuntimeContext(
      adb: adb,
      runner: runner,
      projectRoot: options.projectRoot,
      package: preflightResult.package,
      apk: preflightResult.apk,
      isEmulator: preflightResult.isEmulator,
      launchTimeout: options.launchTimeout,
      dryRun: options.dryRun,
      screenLabel: options.screen,
      proxyHost: options.proxyHost,
      proxyPort: options.proxyPort,
      fridaServerPath: options.fridaServerPath,
      allowDevice: options.allowDevice,
      fridaDownload: options.fridaDownload,
      fridaFetcher: options.fridaFetcher,
      fridaCacheDir: options.fridaCacheDir,
    );

    final requested = <String>{
      if (options.proxyPinning) '--proxy-pinning',
      if (options.frida) '--frida',
    };
    final environment = options.dryRun ? null : await _environment(adb);

    final results = <CheckResult>[];
    for (final check in checks) {
      if (check.optIn && !requested.contains(check.optInFlag)) {
        results.add(CheckResult(
          id: check.id,
          verdict: Verdict.skipped,
          evidence: <String>[
            'not requested: pass ${check.optInFlag} to run it'
          ],
          noteKey: 'rt.note.optIn',
          params: <String, String>{'flag': check.optInFlag},
          duration: Duration.zero,
        ));
        continue;
      }
      if (check.emulatorOnly && !context.isEmulator && !options.allowDevice) {
        results.add(CheckResult(
          id: check.id,
          verdict: Verdict.skipped,
          evidence: <String>[
            'refused: this check changes the device or the app, and ${preflightResult.selectedSerial} is not an emulator',
          ],
          noteKey: 'rt.note.physicalRefused',
          duration: Duration.zero,
        ));
        continue;
      }
      results.add(await check.run(context));
    }

    if (runner is RecordingProcessRunner) {
      commands.addAll((runner as RecordingProcessRunner).commands);
    }

    return RuntimeReport(
      preflight: preflightResult,
      results: results,
      startedAt: started,
      finishedAt: DateTime.now(),
      dryRun: options.dryRun,
      commands: commands,
      environment: environment,
    );
  }

  /// Reads the network state once per run. A failure here never stops a run:
  /// an unknown environment is reported as unknown.
  Future<RuntimeEnvironment> _environment(Adb adb) async {
    final ipLink = await adb.shell('ip link show');
    final dumpsys = await adb.shell('dumpsys connectivity');
    if (!ipLink.ok && !dumpsys.ok) {
      return const RuntimeEnvironment(
        unavailable: <String>[
          'the device did not answer ip link show or dumpsys connectivity'
        ],
      );
    }
    return RuntimeEnvironment.parse(
        ipLink: ipLink.stdout, dumpsys: dumpsys.stdout);
  }

  /// Boots an AVD and waits for it. Only called when `--avd` was passed.
  Future<ProcResult> bootAvd(String name) async {
    final emulator = await runner.run(
        'emulator', <String>['-avd', name, '-no-snapshot-save', '-no-audio'],
        timeout: const Duration(seconds: 20));
    return emulator;
  }

  /// The temp folder the signature check writes into, for cleanup.
  static String workDir(String projectRoot) =>
      p.join(projectRoot, '.secure_app_runtime');

  static void cleanWorkDir(String projectRoot) {
    final directory = Directory(workDir(projectRoot));
    if (directory.existsSync()) directory.deleteSync(recursive: true);
  }
}
