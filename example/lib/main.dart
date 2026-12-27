import 'dart:async';

// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:secure_app/guard.dart';

void main() {
  // One logger for the app, writing to dart:developer by default. Swap the
  // sink for your own backend when you have one.
  SecureLogger.instance =
      SecureLogger(tag: 'demo', sink: const DeveloperSink());
  // The guard covers the output you did not write yourself: print is redacted
  // inside this zone, debugPrint is redacted everywhere in debug and silent in
  // a release build.
  final logs = LogGuard()..installDebugPrint();
  logs.run(() => runApp(GuardDemoApp(logs: logs)));
}

class GuardDemoApp extends StatelessWidget {
  const GuardDemoApp({super.key, required this.logs});

  final LogGuard logs;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'secure_app guard demo',
      home: GuardDemoPage(logs: logs),
    );
  }
}

class GuardDemoPage extends StatefulWidget {
  const GuardDemoPage({super.key, required this.logs});

  final LogGuard logs;

  @override
  State<GuardDemoPage> createState() => _GuardDemoPageState();
}

class _GuardDemoPageState extends State<GuardDemoPage> {
  final SecureLogger logger = SecureLogger(tag: 'demo');
  late final DeviceIntegrity integrity =
      DeviceIntegrity(client: defaultGuardClient());
  late final ScreenGuard screen = ScreenGuard(client: defaultGuardClient());

  DeviceIntegrityResult? result;
  DeviceIntegrityResult? vpn;
  bool captured = false;
  final List<String> screenshots = <String>[];
  late final StreamSubscription<ScreenshotEvent> _screenshots;

  @override
  void initState() {
    super.initState();
    // Block screenshots and the app switcher preview on the screens that
    // show account data.
    screen.enable();
    _screenshots = screen.onScreenshot.listen((event) {
      logger.warn('screenshot taken');
      setState(() =>
          screenshots.add('${DateTime.now().toIso8601String()} ${event.type}'));
    });
  }

  @override
  void dispose() {
    _screenshots.cancel();
    screen.disable();
    super.dispose();
  }

  Future<void> checkDevice() async {
    final check = await integrity.isCompromised();
    logger.info('integrity: ${check.summary}');
    setState(() => result = check);
  }

  /// A VPN in front of a payment screen is a reason to step up, not a
  /// guarantee that the traffic is being read.
  Future<void> checkVpn() async {
    final answer = await integrity.isVpnActive();
    logger.info('vpn: ${answer.summary}');
    setState(() => vpn = answer);
  }

  /// The other way a secret gets out: a print nobody thought about, and a
  /// debugPrint inside a widget. Both are redacted before they are written.
  Future<void> logTheSloppyWay() async {
    // ignore: avoid_print, this is the leak the demo is about
    print(
        'checkout failed for card 4111111111111111, mail mohamed@example.test');
    debugPrint(
        'retrying with Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl');
    setState(() {});
  }

  Future<void> logSomethingSensitive() async {
    // None of this reaches the sink unredacted.
    logger.logHeaders(<String, String>{
      'Authorization':
          'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl',
      'content-type': 'application/json',
    });
    logger.logBody('{"card":"4111111111111111","order":"ORD-9931"}');
    logger.info('charged card 4111111111111111 for customer@example.test');
    setState(() {});
  }

  Future<void> toggleScreenProtection() async {
    if (screen.isEnabled) {
      await screen.disable();
    } else {
      await screen.enable();
    }
    setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    final check = result;
    return Scaffold(
      appBar: AppBar(title: const Text('secure_app guard')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          Text('Screen protection: ${screen.isEnabled ? 'on' : 'off'}'),
          const SizedBox(height: 8),
          FilledButton(
            onPressed: toggleScreenProtection,
            child: Text(screen.isEnabled
                ? 'Disable screen protection'
                : 'Enable screen protection'),
          ),
          const SizedBox(height: 16),
          FilledButton(
              onPressed: checkDevice, child: const Text('Check this device')),
          if (check != null) ...<Widget>[
            const SizedBox(height: 8),
            Text(check.compromised ? 'Compromised' : 'No signal'),
            for (final signal in check.signals)
              Text('  ${signal.name} (${signal.source}) ${signal.detail}'),
            for (final gap in check.unavailable) Text('  not checked: $gap'),
          ],
          const SizedBox(height: 16),
          FilledButton(
              onPressed: checkVpn, child: const Text('Is a VPN active?')),
          if (vpn != null) ...<Widget>[
            const SizedBox(height: 8),
            Text(vpn!.compromised
                ? 'VPN active'
                : (vpn!.unavailable.isEmpty
                    ? 'No VPN detected'
                    : 'VPN unknown: not every source answered')),
            for (final signal in vpn!.signals)
              Text('  ${signal.name} (${signal.source}) ${signal.detail}'),
            for (final gap in vpn!.unavailable) Text('  not checked: $gap'),
          ],
          const SizedBox(height: 16),
          FilledButton(
              onPressed: logSomethingSensitive,
              child: const Text('Log something sensitive')),
          const SizedBox(height: 8),
          FilledButton(
              onPressed: logTheSloppyWay,
              child: const Text('print and debugPrint a secret')),
          Text('Lines the guard had to mask: ${widget.logs.leaks.length}'),
          for (final leak in widget.logs.leaks) Text('  ${leak.summary}'),
          const SizedBox(height: 16),
          FilledButton(
            onPressed: () async {
              final value = await screen.isScreenCaptured();
              setState(() => captured = value ?? false);
            },
            child: const Text('Is the screen being recorded?'),
          ),
          Text(captured
              ? 'Screen is being captured'
              : 'Not captured, or the platform cannot say'),
          const SizedBox(height: 16),
          Text('Screenshots seen: ${screenshots.length}'),
          for (final line in screenshots) Text('  $line'),
        ],
      ),
    );
  }
}
