import 'process_runner.dart';

/// A device adb reported.
class AdbDevice {
  const AdbDevice({required this.serial, required this.state});

  final String serial;
  final String state;

  bool get isUsable => state == 'device';

  /// Emulator serials look like `emulator-5554`.
  bool get isEmulator => serial.startsWith('emulator-');
}

/// The adb surface the runtime checks use, so every call goes through the
/// runner and can be faked.
class Adb {
  Adb(this.runner, {this.serial, this.timeout = const Duration(seconds: 30)});

  final ProcessRunner runner;
  final String? serial;
  final Duration timeout;

  List<String> get _target =>
      serial == null ? const <String>[] : <String>['-s', serial!];

  Future<ProcResult> version() => runner.run('adb', <String>['version'],
      timeout: const Duration(seconds: 10));

  Future<ProcResult> devices() => runner.run('adb', <String>['devices'],
      timeout: const Duration(seconds: 10));

  Future<ProcResult> shell(String command, {Duration? timeout}) =>
      runner.run('adb', <String>[..._target, 'shell', command],
          timeout: timeout ?? this.timeout);

  /// Runs a shell command and returns its raw bytes (screencap, pull-free reads).
  Future<ProcResult> execOut(String command) => runner
      .run('adb', <String>[..._target, 'exec-out', command], timeout: timeout);

  Future<ProcResult> install(String apk, {bool replace = true}) => runner.run(
        'adb',
        <String>[..._target, 'install', if (replace) '-r', apk],
        timeout: const Duration(minutes: 3),
      );

  Future<ProcResult> uninstall(String package) =>
      runner.run('adb', <String>[..._target, 'uninstall', package],
          timeout: const Duration(minutes: 1));

  Future<ProcResult> launch(String package, String? activity) {
    final component = activity == null ? package : '$package/$activity';
    return shell('am start -W -n $component',
        timeout: const Duration(seconds: 45));
  }

  Future<ProcResult> forceStop(String package) =>
      shell('am force-stop $package');

  Future<ProcResult> pidOf(String package) => shell('pidof $package');

  Future<ProcResult> logcat({int lines = 400}) => runner.run('adb',
      <String>[..._target, 'logcat', '-d', '-v', 'brief', '-t', '$lines'],
      timeout: const Duration(seconds: 20));

  Future<ProcResult> clearLogcat() =>
      runner.run('adb', <String>[..._target, 'logcat', '-c'],
          timeout: const Duration(seconds: 10));

  Future<ProcResult> jdwp() => runner.run('adb', <String>[..._target, 'jdwp'],
      timeout: const Duration(seconds: 15));

  Future<ProcResult> forwardJdwp(int port, int pid) => runner.run(
      'adb', <String>[..._target, 'forward', 'tcp:$port', 'jdwp:$pid'],
      timeout: const Duration(seconds: 15));

  /// Copies a local file onto the device.
  Future<ProcResult> push(String local, String remote) => runner.run(
        'adb',
        <String>[..._target, 'push', local, remote],
        timeout: const Duration(minutes: 2),
      );

  /// Forwards a device TCP port to the host, used to confirm a server is up.
  Future<ProcResult> forward(int port) => runner.run(
        'adb',
        <String>[..._target, 'forward', 'tcp:$port', 'tcp:$port'],
        timeout: const Duration(seconds: 15),
      );

  Future<ProcResult> root() => runner.run('adb', <String>[..._target, 'root'],
      timeout: const Duration(seconds: 20));

  /// Makes the system partition writable, needed to install a system CA.
  Future<ProcResult> remount() => runner.run(
        'adb',
        <String>[..._target, 'remount'],
        timeout: const Duration(seconds: 30),
      );

  Future<ProcResult> unroot() =>
      runner.run('adb', <String>[..._target, 'unroot'],
          timeout: const Duration(seconds: 20));

  Future<ProcResult> screencap() => execOut('screencap -p');

  Future<ProcResult> prop(String name) => shell('getprop $name');

  Future<ProcResult> waitForBoot(
      {int attempts = 30,
      Duration interval = const Duration(seconds: 2)}) async {
    for (var attempt = 0; attempt < attempts; attempt++) {
      final booted = await shell('getprop sys.boot_completed');
      if (booted.stdout.trim() == '1') return booted;
      await Future<void>.delayed(interval);
    }
    return ProcResult(
      executable: 'adb',
      args: <String>['shell', 'getprop sys.boot_completed'],
      exitCode: -1,
      stdoutBytes: const <int>[],
      stderr: 'device did not finish booting',
      duration: Duration.zero,
      timedOut: true,
    );
  }

  /// Parses `adb devices` output, skipping the header and offline entries.
  static List<AdbDevice> parseDevices(String output) {
    final devices = <AdbDevice>[];
    for (final line in output.split('\n')) {
      final trimmed = line.trim();
      if (trimmed.isEmpty) continue;
      if (trimmed.startsWith('List of devices')) continue;
      if (trimmed.startsWith('*')) continue;
      final parts = trimmed.split(RegExp(r'\s+'));
      if (parts.length < 2) continue;
      devices.add(AdbDevice(serial: parts[0], state: parts[1]));
    }
    return devices;
  }
}
