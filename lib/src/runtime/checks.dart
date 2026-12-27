import 'dart:io';

import 'apk.dart';
import 'frida_download.dart';
import 'mitm.dart';
import 'process_runner.dart';
import 'adb.dart';
import 'png_probe.dart';
import 'verdict.dart';

/// Everything a runtime check needs, resolved once by the engine.
class RuntimeContext {
  const RuntimeContext({
    required this.adb,
    required this.runner,
    required this.projectRoot,
    required this.package,
    required this.apk,
    required this.isEmulator,
    required this.launchTimeout,
    required this.dryRun,
    this.screenLabel,
    this.proxyHost = '10.0.2.2',
    this.proxyPort = 8080,
    this.fridaServerPath,
    this.allowDevice = false,
    this.fridaDownload = false,
    this.fridaFetcher,
    this.fridaCacheDir,
  });

  final Adb adb;
  final ProcessRunner runner;
  final String projectRoot;
  final PackageInfo package;
  final ApkInfo apk;

  /// True for an emulator serial. Rooting and signature work is limited to
  /// emulators unless the caller opts in.
  final bool isEmulator;

  /// How long to watch the app after an action.
  final Duration launchTimeout;

  final bool dryRun;

  /// A label for the screenshot check, when the caller named the screen.
  final String? screenLabel;

  final String proxyHost;
  final int proxyPort;

  /// A frida-server binary the caller supplied with `--frida-server`.
  final String? fridaServerPath;

  /// True when the caller accepted running device checks on a physical phone.
  final bool allowDevice;

  /// True when `--download` was passed: fetch frida-server from GitHub.
  final bool fridaDownload;

  /// Injected in tests so nothing touches the network.
  final FridaFetcher? fridaFetcher;

  /// Overrides the cache directory (`~/.secure_app/frida`).
  final String? fridaCacheDir;

  Future<ProcResult> tool(String executable, List<String> args,
          {Duration timeout = const Duration(seconds: 60)}) =>
      runner.run(executable, args, timeout: timeout);
}

/// One runtime check.
abstract class RuntimeCheck {
  const RuntimeCheck();

  /// Stable id used in the output, e.g. `root-reaction`.
  String get id;

  /// True when the check needs a rooted device.
  bool get needsRoot => false;

  /// True when the check is only allowed on an emulator by default.
  bool get emulatorOnly => false;

  /// True when the check is opt-in.
  bool get optIn => false;

  /// The flag that requests this check, printed when it was not requested.
  String get optInFlag => '--proxy-pinning';

  Future<CheckResult> run(RuntimeContext context);
}

/// What watching the app after an action produced.
class WatchOutcome {
  const WatchOutcome(
      {required this.verdict,
      required this.evidence,
      this.noteKey,
      this.params = const <String, String>{}});

  final Verdict verdict;
  final List<String> evidence;
  final String? noteKey;
  final Map<String, String> params;
}

/// Detection signals a hardened app writes, and the crash signals every app
/// writes when it dies.
class RuntimeSignals {
  const RuntimeSignals._();

  static final RegExp detection = RegExp(
    r'(root(ed)? detected|jailbreak detected|tamper(ing)? detected|debugger detected|integrity (check )?failed|'
    r'untrusted device|security check failed|device is rooted|running on a rooted)',
    caseSensitive: false,
  );

  static final RegExp crash = RegExp(
    r'(FATAL EXCEPTION|Process: [\w.]+|has died|Force finishing|ANR in |E AndroidRuntime)',
    caseSensitive: false,
  );

  static final RegExp tlsFailure = RegExp(
    r'(SSLHandshakeException|CertPathValidatorException|Trust anchor for certification path not found|'
    r'CertificateException|SSLPeerUnverifiedException|pin verification failed|certificate pinning)',
    caseSensitive: false,
  );

  /// Lines worth keeping as evidence: never the whole log.
  static List<String> interesting(String logcat,
      {int limit = 6, RegExp? extra}) {
    final lines = <String>[];
    for (final line in logcat.split('\n')) {
      final trimmed = line.trim();
      if (trimmed.isEmpty) continue;
      if (!(detection.hasMatch(trimmed) ||
          crash.hasMatch(trimmed) ||
          (extra?.hasMatch(trimmed) ?? false))) {
        continue;
      }
      lines.add(
          trimmed.length > 200 ? '${trimmed.substring(0, 199)}…' : trimmed);
      if (lines.length >= limit) break;
    }
    return lines;
  }
}

/// Launches the app, watches it for the timeout and decides whether it reacted.
///
/// This is the shared body of the root, debugger and signature checks: what
/// differs is the action before the launch, and that is the caller's job.
Future<WatchOutcome> watchAfterLaunch(
  RuntimeContext context, {
  required String action,
  RegExp? extraSignal,
}) async {
  final adb = context.adb;
  final evidence = <String>[];
  final launch =
      await adb.launch(context.package.package, context.package.activity);
  evidence.add('\$ ${launch.command} -> ${launch.exitCode}');
  if (!launch.ok && launch.stdout.trim().isEmpty) {
    evidence.add(launch.stderr.trim().isEmpty
        ? 'no output from am start'
        : launch.stderr.trim());
    return WatchOutcome(
      verdict: Verdict.inconclusive,
      evidence: evidence,
      noteKey: 'rt.note.launchFailed',
      params: <String, String>{'action': action},
    );
  }
  final started = launch.stdout.trim();
  if (started.isNotEmpty) evidence.add(started.split('\n').first);
  final watched =
      await watchRunning(context, action: action, extraSignal: extraSignal);
  return WatchOutcome(
    verdict: watched.verdict,
    evidence: <String>[...evidence, ...watched.evidence],
    noteKey: watched.noteKey,
    params: watched.params,
  );
}

/// Watches an app that something else already started: a running pid, a
/// detection line in logcat, or a process that died.
Future<WatchOutcome> watchRunning(
  RuntimeContext context, {
  required String action,
  RegExp? extraSignal,
}) async {
  final adb = context.adb;
  final evidence = <String>[];

  final deadline = DateTime.now().add(context.launchTimeout);
  var alive = false;
  var polls = 0;
  while (DateTime.now().isBefore(deadline)) {
    final pid = await adb.pidOf(context.package.package);
    polls++;
    if (pid.stdout.trim().isNotEmpty) {
      alive = true;
      break;
    }
    await Future<void>.delayed(const Duration(milliseconds: 250));
  }
  evidence
      .add('pidof after $polls poll(s): ${alive ? 'running' : 'not running'}');

  final logcat = await adb.logcat();
  final interesting =
      RuntimeSignals.interesting(logcat.stdout, extra: extraSignal);
  evidence.addAll(interesting);
  if (interesting.isNotEmpty &&
      RuntimeSignals.detection.hasMatch(interesting.join('\n'))) {
    return WatchOutcome(
        verdict: Verdict.reacted,
        evidence: evidence,
        noteKey: 'rt.note.detectionLogged');
  }
  if (interesting.isNotEmpty &&
      RuntimeSignals.crash.hasMatch(interesting.join('\n'))) {
    return WatchOutcome(
        verdict: Verdict.reacted,
        evidence: evidence,
        noteKey: 'rt.note.crashed');
  }
  if (!alive) {
    // Exited without a crash line: still a reaction, and the report says the
    // app did not stay up rather than claiming a clean detection.
    return WatchOutcome(
        verdict: Verdict.reacted,
        evidence: evidence,
        noteKey: 'rt.note.exited');
  }
  return WatchOutcome(
    verdict: Verdict.noReaction,
    evidence: evidence,
    noteKey: 'rt.note.noReaction',
    params: <String, String>{'action': action},
  );
}

/// Root reaction: does the app refuse to run on a rooted device?
class RootReactionCheck extends RuntimeCheck {
  const RootReactionCheck();

  @override
  String get id => 'root-reaction';

  @override
  bool get needsRoot => true;

  @override
  Future<CheckResult> run(RuntimeContext context) async {
    final started = DateTime.now();
    final evidence = <String>[];
    final adb = context.adb;

    if (!context.isEmulator) {
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: const <String>[
          'root reaction needs a rooted device, and this tool never roots a physical phone'
        ],
        noteKey: 'rt.note.rootPhysical',
        duration: DateTime.now().difference(started),
      );
    }

    final root = await adb.root();
    evidence.add('\$ ${root.command} -> ${root.exitCode}');
    if (root.stderr.trim().isNotEmpty) evidence.add(root.stderr.trim());
    var rooted = root.ok;

    final idResult = await adb.shell('id');
    final isRootShell = idResult.stdout.contains('uid=0');
    evidence.add('\$ ${idResult.command} -> ${idResult.stdout.trim()}');
    if (!isRootShell) {
      final su = await adb.shell('which su');
      final hasSu = su.stdout.trim().isNotEmpty;
      evidence.add('su binary: ${hasSu ? su.stdout.trim() : 'not found'}');
      rooted = rooted || hasSu;
    } else {
      rooted = true;
    }

    if (!rooted) {
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.notRooted',
        duration: DateTime.now().difference(started),
      );
    }

    await adb.clearLogcat();
    await adb.forceStop(context.package.package);
    final outcome = await watchAfterLaunch(context, action: 'root');
    return CheckResult(
      id: id,
      verdict: outcome.verdict,
      evidence: <String>[...evidence, ...outcome.evidence],
      noteKey: outcome.noteKey,
      params: outcome.params,
      duration: DateTime.now().difference(started),
    );
  }
}

/// Debugger reaction: does the app notice an attached debugger?
class DebuggerReactionCheck extends RuntimeCheck {
  const DebuggerReactionCheck();

  @override
  String get id => 'debugger-reaction';

  @override
  Future<CheckResult> run(RuntimeContext context) async {
    final started = DateTime.now();
    final evidence = <String>[];
    final adb = context.adb;

    await adb.clearLogcat();
    await adb.forceStop(context.package.package);
    final launch =
        await adb.launch(context.package.package, context.package.activity);
    evidence.add('\$ ${launch.command} -> ${launch.exitCode}');

    final pid = await adb.pidOf(context.package.package);
    final pidText = pid.stdout.trim();
    evidence.add('pid: ${pidText.isEmpty ? 'not running' : pidText}');
    if (pidText.isEmpty) {
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.notRunning',
        duration: DateTime.now().difference(started),
      );
    }

    final jdwp = await adb.jdwp();
    final pids = jdwp.stdout
        .split(RegExp(r'\s+'))
        .where((value) => value.trim().isNotEmpty)
        .toSet();
    evidence.add(
        '\$ ${jdwp.command} -> ${jdwp.exitCode}${pids.isEmpty ? '' : ': ${pids.join(' ')}'}');
    if (!pids.contains(pidText)) {
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.notDebuggable',
        duration: DateTime.now().difference(started),
      );
    }

    final forward = await adb.forwardJdwp(8700, int.tryParse(pidText) ?? 0);
    evidence.add('\$ ${forward.command} -> ${forward.exitCode}');
    if (!forward.ok) {
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.jdwpForwardFailed',
        duration: DateTime.now().difference(started),
      );
    }

    final outcome = await watchAfterLaunch(context, action: 'debugger');
    return CheckResult(
      id: id,
      verdict: outcome.verdict,
      evidence: <String>[...evidence, ...outcome.evidence],
      noteKey: outcome.noteKey,
      params: outcome.params,
      duration: DateTime.now().difference(started),
    );
  }
}

/// Signature change: does the app refuse to run after it is resigned?
class SignatureChangeCheck extends RuntimeCheck {
  const SignatureChangeCheck();

  @override
  String get id => 'signature-change';

  @override
  bool get emulatorOnly => true;

  @override
  Future<CheckResult> run(RuntimeContext context) async {
    final started = DateTime.now();
    final evidence = <String>[];

    if (!context.apk.exists) {
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: const <String>[
          'no APK to resign: pass --apk or build the app first'
        ],
        noteKey: 'rt.note.noApk',
        duration: DateTime.now().difference(started),
      );
    }

    final workdir = '${context.projectRoot}/.secure_app_runtime';
    final keystore = '$workdir/debug.keystore';
    final resigned = '$workdir/resigned.apk';

    final keytool = await context.tool('keytool', <String>[
      '-genkeypair',
      '-keystore',
      keystore,
      '-storepass',
      'android',
      '-alias',
      'androiddebugkey',
      '-keypass',
      'android',
      '-dname',
      'CN=secure_app',
      '-keyalg',
      'RSA',
      '-validity',
      '10000',
      '-noprompt',
    ]);
    evidence.add('\$ ${keytool.command} -> ${keytool.exitCode}');
    if (!keytool.ok) {
      evidence.add(keytool.stderr.trim().isEmpty
          ? 'keytool did not run'
          : keytool.stderr.trim());
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.keytoolMissing',
        duration: DateTime.now().difference(started),
      );
    }

    final sign = await context.tool('apksigner', <String>[
      'sign',
      '--ks',
      keystore,
      '--ks-pass',
      'pass:android',
      '--key-pass',
      'pass:android',
      '--out',
      resigned,
      context.apk.path,
    ]);
    evidence.add('\$ ${sign.command} -> ${sign.exitCode}');
    if (!sign.ok) {
      evidence.add(sign.stderr.trim().isEmpty
          ? 'apksigner did not run'
          : sign.stderr.trim());
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.apksignerMissing',
        duration: DateTime.now().difference(started),
      );
    }

    // The signature differs, so the old install has to go first.
    final uninstall = await context.adb.uninstall(context.package.package);
    evidence.add('\$ ${uninstall.command} -> ${uninstall.exitCode}');
    final install = await context.adb.install(resigned);
    evidence.add('\$ ${install.command} -> ${install.exitCode}');
    if (!install.ok) {
      evidence.add(install.stderr.trim().isEmpty
          ? install.stdout.trim()
          : install.stderr.trim());
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.installFailed',
        duration: DateTime.now().difference(started),
      );
    }

    await context.adb.clearLogcat();
    final outcome = await watchAfterLaunch(context, action: 'signature');
    return CheckResult(
      id: id,
      verdict: outcome.verdict,
      evidence: <String>[...evidence, ...outcome.evidence],
      noteKey: outcome.noteKey,
      params: outcome.params,
      duration: DateTime.now().difference(started),
    );
  }
}

/// Screenshot protection: is the frame blanked while the app is in front?
class ScreenshotCheck extends RuntimeCheck {
  const ScreenshotCheck();

  @override
  String get id => 'screenshot-protection';

  @override
  Future<CheckResult> run(RuntimeContext context) async {
    final started = DateTime.now();
    final evidence = <String>[];
    final adb = context.adb;

    final launch =
        await adb.launch(context.package.package, context.package.activity);
    evidence.add('\$ ${launch.command} -> ${launch.exitCode}');
    if (!launch.ok) {
      evidence.add(launch.stderr.trim().isEmpty
          ? 'no output from am start'
          : launch.stderr.trim());
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.launchFailed',
        params: <String, String>{'action': 'screenshot'},
        duration: DateTime.now().difference(started),
      );
    }
    final label = context.screenLabel;
    if (label != null) {
      evidence.add('screen label: $label (the tool does not drive the UI)');
    }

    final capture = await adb.screencap();
    evidence.add(
        '\$ ${capture.command} -> ${capture.exitCode}, ${capture.stdoutBytes.length} bytes');
    if (!capture.ok || capture.stdoutBytes.isEmpty) {
      evidence.add(capture.stderr.trim());
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.screencapFailed',
        duration: DateTime.now().difference(started),
      );
    }

    final stats = PngProbe.analyze(capture.stdoutBytes);
    if (stats == null) {
      evidence.add(
          'the capture is not an 8 bit non interlaced PNG, so this tool will not guess');
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: evidence,
        noteKey: 'rt.note.imageUnreadable',
        duration: DateTime.now().difference(started),
      );
    }
    evidence.add(
        'frame ${stats.width}x${stats.height}, non-black ${(stats.nonBlackFraction * 100).toStringAsFixed(2)}% of ${stats.sampled} sampled pixels');

    if (stats.isBlank) {
      return CheckResult(
        id: id,
        verdict: Verdict.reacted,
        evidence: evidence,
        noteKey: 'rt.note.frameBlanked',
        duration: DateTime.now().difference(started),
      );
    }
    return CheckResult(
      id: id,
      verdict: Verdict.noReaction,
      evidence: evidence,
      noteKey: 'rt.note.frameCaptured',
      params: <String, String>{
        'percent': (stats.nonBlackFraction * 100).toStringAsFixed(2)
      },
      duration: DateTime.now().difference(started),
    );
  }
}

/// Pinning at runtime, opt-in: does the app reject an intercepted connection?
///
/// Needs mitmproxy on PATH. Without it the check is skipped, not failed, and
/// the report says the pinning answer is still static only.
class ProxyPinningCheck extends RuntimeCheck {
  ProxyPinningCheck({this.proxy, this.certificatePem});

  /// Injected in tests; the CLI uses the real mitmdump.
  final MitmProxy? proxy;

  /// Overrides `~/.mitmproxy/mitmproxy-ca-cert.pem`.
  final String? certificatePem;

  static const String remotePem = '/data/local/tmp/secure_app_mitm_ca.pem';

  @override
  String get id => 'proxy-pinning';

  @override
  bool get optIn => true;

  @override
  bool get emulatorOnly => true;

  @override
  Future<CheckResult> run(RuntimeContext context) async {
    final started = DateTime.now();
    final evidence = <String>[];
    final adb = context.adb;

    final which = await context.tool('which', <String>['mitmproxy']);
    evidence.add('\$ which mitmproxy -> ${which.exitCode}');
    if (!which.ok || which.stdout.trim().isEmpty) {
      return CheckResult(
        id: id,
        verdict: Verdict.skipped,
        evidence: evidence,
        noteKey: 'rt.note.noMitmproxy',
        duration: DateTime.now().difference(started),
      );
    }

    final server = proxy ?? MitmDumpProxy();
    var startedProxy = false;
    var systemCa = false;
    final notes = <String>[];
    CheckResult? outcome;
    try {
      startedProxy = await server.start(context.proxyPort);
      evidence.add(
          'mitmdump on port ${context.proxyPort}: ${startedProxy ? 'started' : 'did not start'}');
      if (!startedProxy) {
        return CheckResult(
          id: id,
          verdict: Verdict.inconclusive,
          evidence: evidence,
          noteKey: 'rt.note.proxyStartFailed',
          duration: DateTime.now().difference(started),
        );
      }

      systemCa = await _installCertificates(context, evidence, notes);
      await _setProxy(context, evidence, on: true);

      await adb.clearLogcat();
      await adb.forceStop(context.package.package);
      final watched = await watchAfterLaunch(context,
          action: 'proxy', extraSignal: RuntimeSignals.tlsFailure);
      evidence.addAll(watched.evidence);

      final requests = await server.requests();
      final hosts = <String>[];
      for (final request in requests) {
        final uri = Uri.tryParse(request.split(' ').skip(1).join(' '));
        final host = uri?.host ?? '';
        if (host.isNotEmpty && !hosts.contains(host)) hosts.add(host);
      }
      if (requests.isNotEmpty) {
        evidence.add(
            'mitmproxy decrypted ${requests.length} request(s) from the app: ${requests.take(3).join('; ')}');
        outcome = CheckResult(
          id: id,
          verdict: Verdict.noReaction,
          evidence: const <String>[],
          noteKey: 'rt.note.proxyAccepted',
          params: <String, String>{
            'count': '${requests.length}',
            'hosts': hosts.isEmpty ? 'the app' : hosts.join(', '),
          },
          duration: Duration.zero,
        );
      } else if (RuntimeSignals.tlsFailure
          .hasMatch(watched.evidence.join('\n'))) {
        outcome = CheckResult(
          id: id,
          verdict: Verdict.reacted,
          evidence: const <String>[],
          noteKey: 'rt.note.tlsRejected',
          duration: Duration.zero,
        );
      } else if (watched.verdict == Verdict.reacted) {
        outcome = CheckResult(
          id: id,
          verdict: Verdict.reacted,
          evidence: const <String>[],
          noteKey: watched.noteKey,
          params: watched.params,
          duration: Duration.zero,
        );
      } else {
        outcome = CheckResult(
          id: id,
          verdict: Verdict.inconclusive,
          evidence: const <String>[],
          noteKey: 'rt.note.proxyNoTraffic',
          params: <String, String>{
            'seconds': '${context.launchTimeout.inSeconds}'
          },
          duration: Duration.zero,
        );
      }
    } catch (error) {
      evidence.add('the check threw: $error');
      outcome = CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: const <String>[],
        noteKey: 'rt.note.proxyError',
        duration: Duration.zero,
      );
    } finally {
      // The device goes back exactly as it was found.
      evidence.addAll(await _cleanup(context, server,
          startedProxy: startedProxy, systemCa: systemCa));
    }

    return CheckResult(
      id: id,
      verdict: outcome.verdict,
      evidence: <String>[...evidence, ...outcome.evidence, ...notes],
      noteKey: outcome.noteKey,
      params: <String, String>{
        ...outcome.params,
        'proxy': '${context.proxyHost}:${context.proxyPort}'
      },
      duration: DateTime.now().difference(started),
    );
  }

  /// The CA goes on twice: as a user certificate, and as a system CA when the
  /// emulator lets us remount. A failed remount is a note, not a failure.
  Future<bool> _installCertificates(
      RuntimeContext context, List<String> evidence, List<String> notes) async {
    final adb = context.adb;
    final pem = certificatePem ?? MitmCertificate.defaultPemPath();
    if (!File(pem).existsSync()) {
      notes.add(
          'the mitmproxy CA was not found at $pem, so the app may reject the connection for the wrong reason');
      return false;
    }
    final hashResult = await context.tool(
        'openssl', <String>['x509', '-subject_hash_old', '-in', pem, '-noout']);
    final hash =
        hashResult.ok ? hashResult.stdout.trim().split('\n').first.trim() : '';
    evidence.add(
        '\$ openssl x509 -subject_hash_old -> ${hash.isEmpty ? 'failed' : hash}');

    final push = await adb.push(pem, remotePem);
    evidence.add('\$ ${push.command} -> ${push.exitCode}');

    // User certificate: enough for apps that trust user CAs.
    if (hash.isNotEmpty) {
      final userDir =
          await adb.shell('mkdir -p /data/misc/user/0/cacerts-added');
      evidence.add('\$ ${userDir.command} -> ${userDir.exitCode}');
      final userCa = await adb
          .shell('cp $remotePem /data/misc/user/0/cacerts-added/$hash.0');
      evidence.add('\$ ${userCa.command} -> ${userCa.exitCode}');
    }

    final root = await adb.root();
    evidence.add('\$ ${root.command} -> ${root.exitCode}');
    final remount = await adb.remount();
    evidence.add('\$ ${remount.command} -> ${remount.exitCode}');
    if (!remount.ok || hash.isEmpty) {
      notes.add(
          'the system CA could not be installed (remount failed or the CA hash was unavailable), '
          'so only the user certificate is in place; an app that trusts only system CAs will still reject the proxy');
      return false;
    }
    final systemCa =
        await adb.shell('cp $remotePem /system/etc/security/cacerts/$hash.0');
    evidence.add('\$ ${systemCa.command} -> ${systemCa.exitCode}');
    if (!systemCa.ok) {
      notes.add(
          'copying the CA into /system/etc/security/cacerts failed, so only the user certificate is in place');
      return false;
    }
    return true;
  }

  Future<void> _setProxy(RuntimeContext context, List<String> evidence,
      {required bool on}) async {
    final value = on ? '${context.proxyHost}:${context.proxyPort}' : ':0';
    final result =
        await context.adb.shell('settings put global http_proxy $value');
    evidence
        .add('\$ settings put global http_proxy $value -> ${result.exitCode}');
  }

  Future<List<String>> _cleanup(
    RuntimeContext context,
    MitmProxy server, {
    required bool startedProxy,
    required bool systemCa,
  }) async {
    final adb = context.adb;
    final notes = <String>[];
    final clear = await adb.shell('settings put global http_proxy :0');
    notes.add('cleanup: clear the proxy -> ${clear.exitCode}');
    final hash = await _androidCaName(context);
    if (hash != null) {
      final userRemove =
          await adb.shell('rm -f /data/misc/user/0/cacerts-added/$hash.0');
      notes.add('cleanup: remove the user CA -> ${userRemove.exitCode}');
      if (systemCa) {
        final systemRemove =
            await adb.shell('rm -f /system/etc/security/cacerts/$hash.0');
        notes.add('cleanup: remove the system CA -> ${systemRemove.exitCode}');
      }
    }
    final pem = await adb.shell('rm -f $remotePem');
    notes.add('cleanup: remove the pushed CA file -> ${pem.exitCode}');
    if (startedProxy) {
      await server.stop();
      notes.add('cleanup: mitmdump stopped');
    }
    final stop = await adb.forceStop(context.package.package);
    notes.add(
        'cleanup: am force-stop ${context.package.package} -> ${stop.exitCode}');
    return notes;
  }

  Future<String?> _androidCaName(RuntimeContext context) async {
    final pem = certificatePem ?? MitmCertificate.defaultPemPath();
    if (!File(pem).existsSync()) return null;
    final result = await context.tool(
        'openssl', <String>['x509', '-subject_hash_old', '-in', pem, '-noout']);
    final hash = result.stdout.trim().split('\n').first.trim();
    return hash.isEmpty ? null : hash;
  }
}

/// Frida reaction: does the app notice an instrumented process?
///
/// Opt-in with `--frida`, because it needs a frida-server binary the caller
/// supplies and a rooted device. Everything it starts, it also removes: the
/// server is killed, the pushed binary is deleted and the app is stopped, even
/// when the check throws.
class FridaReactionCheck extends RuntimeCheck {
  const FridaReactionCheck();

  /// Where the binary is pushed. Fixed so cleanup can always find it.
  static const String remotePath = '/data/local/tmp/secure_app_frida_server';

  /// frida-server's default port.
  static const int port = 27042;

  @override
  String get id => 'frida-reaction';

  @override
  bool get optIn => true;

  @override
  String get optInFlag => '--frida';

  @override
  bool get needsRoot => true;

  @override
  bool get emulatorOnly => true;

  @override
  Future<CheckResult> run(RuntimeContext context) async {
    final started = DateTime.now();
    if (!context.isEmulator && !context.allowDevice) {
      return CheckResult(
        id: id,
        verdict: Verdict.skipped,
        evidence: const <String>[
          'refused: frida needs a rooted device, and this is not an emulator. Pass --allow-device if you really mean it.',
        ],
        noteKey: 'rt.note.fridaPhysical',
        duration: DateTime.now().difference(started),
      );
    }

    final evidence = <String>[];
    var cleanup = <String>[];
    CheckResult outcome;
    try {
      outcome = await _inspect(context, evidence);
    } catch (error) {
      evidence.add('the check threw: $error');
      outcome = CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: const <String>[],
        noteKey: 'rt.note.fridaError',
        duration: Duration.zero,
      );
    } finally {
      // Cleanup runs whatever happened above: a frida-server left running on a
      // device is a security problem of its own.
      cleanup = await _cleanup(context);
    }

    return CheckResult(
      id: id,
      verdict: outcome.verdict,
      evidence: <String>[...evidence, ...outcome.evidence, ...cleanup],
      noteKey: outcome.noteKey,
      params: outcome.params,
      duration: DateTime.now().difference(started),
    );
  }

  Future<CheckResult> _inspect(
      RuntimeContext context, List<String> evidence) async {
    final adb = context.adb;

    final abi = await adb.prop('ro.product.cpu.abi');
    final abiName = abi.stdout.trim();
    evidence
        .add('\$ ${abi.command} -> ${abiName.isEmpty ? 'unknown' : abiName}');

    var server = await _resolveServer(context, evidence);
    if (server == null && context.fridaDownload) {
      final downloaded = await _download(context, abiName, evidence);
      server = downloaded.path;
      if (server == null) {
        return CheckResult(
          id: id,
          verdict: Verdict.skipped,
          evidence: const <String>[],
          noteKey: 'rt.note.fridaDownloadFailed',
          params: <String, String>{
            'reason': downloaded.reason ?? 'the download failed'
          },
          duration: Duration.zero,
        );
      }
    }
    if (server == null) {
      return CheckResult(
        id: id,
        verdict: Verdict.skipped,
        evidence: const <String>[],
        noteKey: 'rt.note.fridaMissing',
        params: <String, String>{
          'abi': abiName.isEmpty ? 'android-<abi>' : 'android-$abiName',
          'cache': FridaDownloader.defaultCacheDir(),
        },
        duration: Duration.zero,
      );
    }

    final root = await adb.root();
    evidence.add('\$ ${root.command} -> ${root.exitCode}');
    final idResult = await adb.shell('id');
    evidence.add('\$ ${idResult.command} -> ${idResult.stdout.trim()}');
    if (!idResult.stdout.contains('uid=0')) {
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: const <String>[],
        noteKey: 'rt.note.notRooted',
        duration: Duration.zero,
      );
    }

    final push = await adb.push(server, remotePath);
    evidence.add('\$ ${push.command} -> ${push.exitCode}');
    if (!push.ok) {
      if (push.stderr.trim().isNotEmpty) evidence.add(push.stderr.trim());
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: const <String>[],
        noteKey: 'rt.note.fridaPushFailed',
        duration: Duration.zero,
      );
    }
    final chmod = await adb.shell('chmod 755 $remotePath');
    evidence.add('\$ ${chmod.command} -> ${chmod.exitCode}');

    // A stale server from an earlier run would answer the port check for us.
    await adb.shell('pkill -f frida-server');
    final start = await adb.shell('nohup $remotePath >/dev/null 2>&1 &');
    evidence.add('\$ ${start.command} -> ${start.exitCode}');

    final listening = await _waitForPort(context, evidence);
    if (!listening) {
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: const <String>[],
        noteKey: 'rt.note.fridaNotListening',
        duration: Duration.zero,
      );
    }

    await adb.clearLogcat();
    await adb.forceStop(context.package.package);
    final attached = await _attach(context, evidence);
    final watched = await watchRunning(context, action: 'frida');
    if (watched.verdict == Verdict.noReaction && !attached) {
      // The app stayed up, but no session was ever attached, so this is not
      // evidence that it fails to notice instrumentation.
      return CheckResult(
        id: id,
        verdict: Verdict.inconclusive,
        evidence: watched.evidence,
        noteKey: 'rt.note.fridaNoSession',
        duration: Duration.zero,
      );
    }
    return CheckResult(
      id: id,
      verdict: watched.verdict,
      evidence: watched.evidence,
      noteKey: watched.noteKey,
      params: watched.params,
      duration: Duration.zero,
    );
  }

  /// `--download`: fetch the release matching the installed frida, cache it,
  /// and reuse the cache on later runs.
  Future<FridaFetchResult> _download(
      RuntimeContext context, String abiName, List<String> evidence) async {
    final version = await installedFridaVersion(context.runner);
    evidence.add('\$ frida --version -> ${version ?? 'not installed'}');
    if (version == null) {
      return const FridaFetchResult(
        reason:
            'cannot tell which frida version to download: the frida CLI is not on PATH. '
            'Install it with "pip install frida-tools", or pass --frida-server <path>.',
      );
    }
    if (abiName.isEmpty) {
      return const FridaFetchResult(
          reason:
              'the device did not report an ABI, so no build can be chosen.');
    }
    final abi = FridaDownloader.fridaAbi(abiName);
    evidence.add('frida $version, abi $abiName -> $abi');
    final downloader = FridaDownloader(
      runner: context.runner,
      fetcher: context.fridaFetcher,
      cacheDir: context.fridaCacheDir,
    );
    final result = await downloader.ensure(version: version, abi: abi);
    evidence.addAll(result.evidence);
    return result;
  }

  /// `--frida-server`, the cache, then PATH.
  Future<String?> _resolveServer(
      RuntimeContext context, List<String> evidence) async {
    final explicit = context.fridaServerPath;
    if (explicit != null) {
      evidence.add('--frida-server $explicit');
      if (File(explicit).existsSync()) return explicit;
      evidence.add('that file does not exist');
      return null;
    }
    final which = await context.tool('which', <String>['frida-server']);
    evidence.add('\$ which frida-server -> ${which.exitCode}');
    final found = which.stdout.trim();
    if (which.ok && found.isNotEmpty) {
      evidence.add('frida-server: ${found.split('\n').first}');
      return found.split('\n').first;
    }
    return null;
  }

  /// Confirms the server is up: a live pid and the port either listening in
  /// /proc/net/tcp or reachable through an adb forward.
  Future<bool> _waitForPort(
      RuntimeContext context, List<String> evidence) async {
    final adb = context.adb;
    final hexPort = port.toRadixString(16).toUpperCase();
    for (var attempt = 0; attempt < 10; attempt++) {
      final pid = await adb.shell('pidof frida-server');
      final running = pid.stdout.trim().isNotEmpty;
      if (running) {
        final table =
            await adb.shell('cat /proc/net/tcp /proc/net/tcp6 2>/dev/null');
        if (table.stdout.toUpperCase().contains(hexPort)) {
          evidence.add(
              'frida-server pid ${pid.stdout.trim()}, port $port listening');
          return true;
        }
        final forward = await adb.forward(port);
        evidence.add('\$ ${forward.command} -> ${forward.exitCode}');
        if (forward.ok) {
          evidence.add(
              'frida-server pid ${pid.stdout.trim()}, port $port reachable through adb forward');
          return true;
        }
      }
      await Future<void>.delayed(const Duration(milliseconds: 300));
    }
    evidence
        .add('frida-server did not start listening on port $port within 3s');
    return false;
  }

  /// Attaches with the frida CLI when it is installed. Without it the app is
  /// still launched while the server runs, which some detections notice, but
  /// that is not an attach and the report says so.
  Future<bool> _attach(RuntimeContext context, List<String> evidence) async {
    final which = await context.tool('which', <String>['frida']);
    evidence.add('\$ which frida -> ${which.exitCode}');
    if (!which.ok || which.stdout.trim().isEmpty) {
      evidence.add('frida CLI not on PATH: no session will be attached');
      await context.adb
          .launch(context.package.package, context.package.activity);
      return false;
    }
    final attach = await context.tool(
      'frida',
      <String>[
        '-U',
        '-f',
        context.package.package,
        '--no-pause',
        '-q',
        '-e',
        'setTimeout(function () {}, 2000);',
      ],
      timeout: const Duration(seconds: 25),
    );
    evidence.add(
        '\$ frida -U -f ${context.package.package} --no-pause -q -e … -> ${attach.exitCode}');
    if (attach.stderr.trim().isNotEmpty) {
      final line = attach.stderr.trim().split('\n').first;
      evidence.add(line.length > 160 ? '${line.substring(0, 159)}…' : line);
    }
    return attach.ok;
  }

  Future<List<String>> _cleanup(RuntimeContext context) async {
    final adb = context.adb;
    final notes = <String>[];
    final kill = await adb.shell('pkill -f frida-server');
    notes.add('cleanup: pkill -f frida-server -> ${kill.exitCode}');
    final remove = await adb.shell('rm -f $remotePath');
    notes.add('cleanup: rm -f $remotePath -> ${remove.exitCode}');
    final stop = await adb.forceStop(context.package.package);
    notes.add(
        'cleanup: am force-stop ${context.package.package} -> ${stop.exitCode}');
    return notes;
  }
}

List<RuntimeCheck> defaultRuntimeChecks() => <RuntimeCheck>[
      const RootReactionCheck(),
      const DebuggerReactionCheck(),
      const SignatureChangeCheck(),
      const ScreenshotCheck(),
      ProxyPinningCheck(),
      const FridaReactionCheck(),
    ];
