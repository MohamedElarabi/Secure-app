import 'dart:async';

import 'package:dio/dio.dart';
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:secure_app/guard.dart';

import 'guard/guard_dio_interceptor.dart';
import 'guard/policy.dart';
import 'guard/secure_app_guard.dart';
import 'secure_dio_logger.dart';

void main() {
  runApp(const DemoApp());
}

class DemoApp extends StatelessWidget {
  const DemoApp({super.key, this.guardClient});

  /// Injected by the widget tests, so they never need a platform channel. In
  /// the real app this is null and the plugin's channels are used.
  final GuardClient? guardClient;

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'secure_app demo',
      theme: ThemeData(
          colorSchemeSeed: const Color(0xFF0B6E4F), useMaterial3: true),
      home: DemoHomePage(guardClient: guardClient),
    );
  }
}

class DemoHomePage extends StatefulWidget {
  const DemoHomePage({super.key, this.guardClient});

  final GuardClient? guardClient;

  @override
  State<DemoHomePage> createState() => _DemoHomePageState();
}

class _DemoHomePageState extends State<DemoHomePage> {
  // 1. Logger
  final BufferSink loggerSink = BufferSink();
  late final SecureLogger logger =
      SecureLogger(tag: 'checkout', sink: loggerSink);

  // 2. dio
  final BufferSink dioSink = BufferSink();
  final BufferSink guardSink = BufferSink();
  late final Dio dio = Dio(BaseOptions(
    connectTimeout: const Duration(seconds: 10),
    receiveTimeout: const Duration(seconds: 10),
  ))
    ..interceptors
        .add(SecureDioLogger(logger: SecureLogger(tag: 'dio', sink: dioSink)))
    ..interceptors.add(GuardDioInterceptor(
      guard: SecureAppGuard.instance..sink = guardSink,
    ));

  // 3. Integrity
  late final GuardClient _client = widget.guardClient ?? defaultGuardClient();
  late final DeviceIntegrity integrity = DeviceIntegrity(client: _client);
  DeviceIntegrityResult? integrityResult;
  bool integrityRunning = false;

  // 4. Screen guard
  late final ScreenGuard screen = ScreenGuard(client: _client);
  late final StreamSubscription<ScreenshotEvent> screenshotSubscription;
  int screenshots = 0;

  // 5. Threat response policy: the same device, five policies.
  final Map<String, ThreatDecision> policyDecisions =
      <String, ThreatDecision>{};
  bool policyRunning = false;

  /// The production policy, watched: a screenshot pushes a new decision.
  late final ThreatGuard policyGuard =
      DemoSecurityPolicies.guard(DemoSecurityPolicies.production(), _client);
  StreamSubscription<ThreatDecision>? policyWatch;
  final List<String> watchLog = <String>[];
  int watchDecisions = 0;

  // 6. Per-screen protection: FLAG_SECURE on one screen, not the whole app.
  late final ScreenProtection screenProtection =
      ScreenProtection(guard: screen);
  late final StreamSubscription<bool> protectionChanges;

  // 6. Scan commands
  static const String scanCommands = '''
dart run secure_app scan .
dart run secure_app fix --dry-run
dart run secure_app runtime . --check''';

  @override
  void initState() {
    super.initState();
    screenshotSubscription = screen.onScreenshot.listen((event) {
      logger.warn('screenshot detected');
      setState(() => screenshots++);
    });
    // The panel shows which screens are protected, so it redraws when the last
    // one leaves. Without this it would keep saying "yes" until something else
    // happened to rebuild it.
    protectionChanges = screenProtection.changes.listen((_) {
      if (mounted) {
        setState(() {});
      }
    });
  }

  @override
  void dispose() {
    screenshotSubscription.cancel();
    policyWatch?.cancel();
    protectionChanges.cancel();
    super.dispose();
  }

  Future<void> runLoggerDemo() async {
    loggerSink.clear();
    // A payment call, the way it usually leaks: a bearer header, a card number
    // in the body, a phone number in the query string.
    logger.logHeaders(<String, String>{
      'Authorization':
          'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.c2lnbmF0dXJlLWhlcmU',
      'Content-Type': 'application/json',
      'X-Request-Id': 'req_9931',
    });
    logger.logUrl(Uri.parse(
        'https://api.demo.test/v1/pay?phone=%2B201029124239&order=ORD-9931'));
    logger.logBody(
        '{"card":"4111111111111111","cvv":"737","amount":1250.75,"order":"ORD-9931"}');
    logger.info('charge started for +201029124239');
    setState(() {});
  }

  Future<void> runDioDemo() async {
    dioSink.clear();
    setState(() {});
    try {
      await dio.get<dynamic>(
        'https://jsonplaceholder.typicode.com/todos/1',
        queryParameters: <String, Object?>{
          'phone': '+201029124239',
          'token': 'abc123def456'
        },
        options: Options(headers: <String, Object?>{
          'Authorization':
              'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.c2lnbmF0dXJlLWhlcmU',
        }),
      );
    } on Object catch (error) {
      // The interceptor already logged the failure, redacted.
      logger.error('dio demo failed', error: error);
    }
    setState(() {});
  }

  Future<void> runIntegrityDemo() async {
    setState(() => integrityRunning = true);
    final result = await integrity.isCompromised();
    setState(() {
      integrityResult = result;
      integrityRunning = false;
    });
  }

  Future<void> runPolicyDemo() async {
    setState(() => policyRunning = true);
    final production = await DemoSecurityPolicies.guard(
            DemoSecurityPolicies.production(), _client)
        .evaluate();
    final staging = await DemoSecurityPolicies.guard(
            DemoSecurityPolicies.staging(), _client)
        .evaluate();
    final test =
        await DemoSecurityPolicies.guard(DemoSecurityPolicies.test(), _client)
            .evaluate();
    // The fourth is the app's own: a name it chose, a threat it declared, and a
    // signal from its own detector. The signal is simulated here so the policy
    // has something of its own to decide about.
    final development = await DemoSecurityPolicies.guard(
      DemoSecurityPolicies.development(),
      _client,
    ).evaluate();
    final stagingEu = await DemoSecurityPolicies.guard(
      DemoSecurityPolicies.stagingEu(),
      _client,
      signals: const <IntegritySignal>[
        IntegritySignal(
          name: DemoSecurityPolicies.overlaySignal,
          source: 'demo',
          detail: 'simulated skimmer detector',
        ),
      ],
    ).evaluate();
    setState(() {
      policyDecisions
        ..['production'] = production
        ..['staging'] = staging
        ..['test'] = test
        ..['development'] = development
        ..['staging-eu'] = stagingEu;
      policyRunning = false;
    });
  }

  Future<void> toggleScreenGuard() async {
    if (screen.isEnabled) {
      await screen.disable();
    } else {
      await screen.enable();
    }
    setState(() {});
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('secure_app demo')),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          _Section(
            title: '1. Redacting logger',
            description:
                'Logs a payment call with an Authorization header, a card number in the '
                'body and a phone number in the URL. The panel shows exactly what the sink received.',
            action: FilledButton(
                onPressed: runLoggerDemo, child: const Text('Log the call')),
            result: loggerSink.lines.isEmpty
                ? 'No lines logged yet.'
                : loggerSink.lines.join('\n'),
          ),
          _Section(
            title: '2. dio interceptor',
            description:
                'A real request to jsonplaceholder.typicode.com through SecureDioLogger, '
                'with a token in the query string and a bearer header. Needs network access.',
            action: FilledButton(
                onPressed: runDioDemo, child: const Text('Make the request')),
            result: dioSink.lines.isEmpty
                ? 'No request made yet.'
                : dioSink.lines.join('\n'),
          ),
          _Section(
            title: '3. Device integrity',
            description:
                'Runs isCompromised() and lists every signal with the side that found it. '
                'If the native channel is not available on this platform, the panel says so.',
            action: FilledButton(
              onPressed: integrityRunning ? null : runIntegrityDemo,
              child: Text(integrityRunning ? 'Checking…' : 'Check this device'),
            ),
            result: _integrityPanel(),
          ),
          _Section(
            title: '4. Screen guard',
            description:
                'FLAG_SECURE on Android, a cover on iOS. Counts screenshots taken while '
                'the app is open (Android: MediaStore observer, iOS: screenshot notification).',
            action: FilledButton(
              onPressed: toggleScreenGuard,
              child: Text(screen.isEnabled
                  ? 'Disable screen protection'
                  : 'Enable screen protection'),
            ),
            result:
                'Screen protection: ${screen.isEnabled ? 'ACTIVE' : 'off'}\n'
                'Screenshots detected: $screenshots',
          ),
          _Section(
            title: '5. Guard file and its dio interceptor',
            description:
                'The same pattern an app ships: one SecureAppGuard built on the package '
                'exports, and GuardDioInterceptor wired into dio. This runs a request and a '
                'failing request through it, with a card number and a token in the payload.',
            action: FilledButton(
                onPressed: runGuardDemo,
                child: const Text('Run the guard interceptor')),
            result: guardSink.lines.isEmpty
                ? 'Nothing logged yet.'
                : guardSink.lines.join('\n'),
          ),
          _Section(
            title: '7. Threat response policy',
            description:
                'The same device, five policies: the four environments the package ships, and one '
                'built from scratch. Production stops on root, hooking, a debugger or tampering, and '
                'takes the transfer and card screens offline on a VPN. Staging never stops the app and '
                'only takes them offline on root or hooking. Test, for QA, allows a debugger and an '
                'emulator. Development allows everything. staging-eu has a name the app chose, a '
                'threat it declared (card-skimmer), and a signal from its own detector. '
                '\'Simulate a screenshot\' reports one through watch(): a new decision arrives without '
                'anyone polling.',
            action: Wrap(
              spacing: 8,
              runSpacing: 8,
              children: <Widget>[
                FilledButton(
                  onPressed: policyRunning ? null : runPolicyDemo,
                  child: Text(policyRunning
                      ? 'Evaluating…'
                      : 'Apply all five policies'),
                ),
                OutlinedButton(
                  onPressed: runScreenshotDemo,
                  child: const Text('Simulate a screenshot'),
                ),
              ],
            ),
            result: _policyPanel(),
            monospace: true,
          ),
          _Section(
            title: '8. Per-screen protection',
            description:
                'FLAG_SECURE on one screen, not the whole app. The button pushes a protected '
                'route: protection goes on when it opens and off when it is popped, and the panel '
                'shows which screens are protected and whether the flag is on.',
            action: FilledButton(
              onPressed: openProtectedScreen,
              child: const Text('Open the card screen'),
            ),
            result: _protectionPanel(),
            monospace: true,
          ),
          const _Section(
            title: '6. How to scan this app',
            description:
                'From this project directory, with the package resolved by flutter pub get:',
            action: SizedBox.shrink(),
            result: scanCommands,
            monospace: true,
          ),
        ],
      ),
    );
  }

  /// Starts the decision stream once, then reports a screenshot through it.
  Future<void> runScreenshotDemo() async {
    policyWatch ??= policyGuard.watch().listen((decision) {
      setState(() {
        watchDecisions++;
        watchLog.insert(0, '#$watchDecisions  ${decision.summary}');
        if (watchLog.length > 3) {
          watchLog.removeLast();
        }
      });
    });
    // The platform channel is one way to learn about a screenshot. This reports
    // one through the guard's own path, which is what a custom native module
    // would do.
    await policyGuard.reportScreenshot(detail: 'simulated in the demo');
    await Future<void>.delayed(const Duration(milliseconds: 20));
    if (mounted) {
      setState(() {});
    }
  }

  /// Pushes a screen that protects itself while it is open.
  Future<void> openProtectedScreen() async {
    await Navigator.of(context).push<void>(MaterialPageRoute<void>(
      builder: (_) => SecureScreen(
        name: 'cardDetails',
        protection: screenProtection,
        child: Scaffold(
          appBar: AppBar(title: const Text('Card details')),
          body: const Padding(
            padding: EdgeInsets.all(24),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text('Card number  4111 1111 1111 1111'),
                SizedBox(height: 8),
                Text('CVV  737'),
                SizedBox(height: 24),
                Text(
                  'This screen is protected, the rest of the app is not. On Android it is '
                  'blank in a screenshot or a screen recording; on iOS the app switcher '
                  'snapshot is covered. Pop it and the protection goes off again.',
                ),
              ],
            ),
          ),
        ),
      ),
    ));
    if (mounted) {
      setState(() {});
    }
  }

  /// What each policy decided, and why.
  String _policyPanel() {
    final lines = <String>[];
    if (policyDecisions.isEmpty) {
      lines.add('No decision yet. Run the policies on this device.');
    }
    for (final entry in policyDecisions.entries) {
      final decision = entry.value;
      lines.add(entry.key.toUpperCase());
      if (decision.detected.isEmpty) {
        lines.add('  nothing detected');
      }
      for (final verdict in decision.detected) {
        final signals = verdict.signals.map((signal) => signal.name).join(', ');
        lines.add('  ${verdict.threat.id.padRight(16)}'
            '${verdict.action.name.padRight(9)}$signals');
      }
      for (final feature in decision.featureAvailability.entries) {
        lines.add('  ${feature.key.padRight(16)}'
            '${feature.value ? 'available' : 'OFFLINE'}');
      }
      for (final gap in decision.unchecked) {
        lines.add('  not checked: $gap');
      }
      lines.add('');
    }
    if (watchLog.isNotEmpty) {
      lines.add('WATCH()');
      for (final line in watchLog) {
        lines.add('  $line');
      }
    }
    return lines.join('\n').trimRight();
  }

  /// Which screens are protected right now, and whether the flag is on.
  String _protectionPanel() {
    final screens = screenProtection.screens.toList()..sort();
    return 'protecting  : ${screenProtection.isProtecting ? 'yes' : 'no'}\n'
        'flag on     : ${screenProtection.isEnabled ? 'yes' : 'no'}\n'
        'screens     : ${screens.isEmpty ? '(none)' : screens.join(', ')}\n'
        'whole app   : ${screen.isEnabled ? 'on' : 'off'}';
  }

  /// Exercises the guard file the way an app would: through its dio interceptor.
  void runGuardDemo() {
    guardSink.clear();
    final interceptor =
        GuardDioInterceptor(guard: SecureAppGuard.instance..sink = guardSink);
    final options = RequestOptions(
      path: 'https://api.demo.test/v1/pay',
      method: 'POST',
      headers: <String, Object?>{
        'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig'
      },
      data:
          '{"card":"4111111111111111","transactionId":"TX-9931","onetimeCode":"482913"}',
    );
    interceptor.onRequest(options, RequestInterceptorHandler());
    interceptor.onResponse(
      Response<dynamic>(
        requestOptions: options,
        statusCode: 200,
        data: '{"status":"approved","card":"4111111111111111"}',
      ),
      ResponseInterceptorHandler(),
    );
    interceptor.onError(
      DioException(
        requestOptions: options,
        type: DioExceptionType.badResponse,
        response: Response<dynamic>(
          requestOptions: options,
          statusCode: 402,
          data: '{"error":"declined","card":"4111111111111111"}',
        ),
      ),
      ErrorInterceptorHandler(),
    );
    setState(() {});
  }

  String _integrityPanel() {
    final result = integrityResult;
    if (result == null) return 'Not checked yet.';
    final buffer = StringBuffer();
    if (result.compromised) {
      buffer.writeln('COMPROMISED');
    } else if (result.unavailable.isNotEmpty) {
      buffer.writeln('NOT FULLY CHECKED');
    } else {
      buffer.writeln('No signals. The device looks clean.');
    }
    buffer.writeln(
        'sources that answered: ${result.sources.isEmpty ? 'none' : result.sources.join(', ')}');
    for (final signal in result.signals) {
      buffer.writeln(
          '  signal: ${signal.name} [${signal.source}] ${signal.detail}');
    }
    for (final gap in result.unavailable) {
      buffer.writeln('  not checked: $gap');
    }
    return buffer.toString().trimRight();
  }
}

class _Section extends StatelessWidget {
  const _Section({
    required this.title,
    required this.description,
    required this.action,
    required this.result,
    this.monospace = false,
  });

  final String title;
  final String description;
  final Widget action;
  final String result;
  final bool monospace;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    return Card(
      margin: const EdgeInsets.only(bottom: 16),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: <Widget>[
            Text(title, style: theme.textTheme.titleMedium),
            const SizedBox(height: 6),
            Text(description, style: theme.textTheme.bodySmall),
            const SizedBox(height: 12),
            action,
            const SizedBox(height: 12),
            Container(
              width: double.infinity,
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: theme.colorScheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(8),
              ),
              // A monospace panel is a table of aligned columns: scrolling it
              // sideways keeps the columns, where wrapping them on a phone
              // would destroy the alignment.
              child: monospace
                  ? SingleChildScrollView(
                      scrollDirection: Axis.horizontal,
                      child: SelectableText(
                        result,
                        style: theme.textTheme.bodySmall
                            ?.copyWith(fontFamily: 'monospace'),
                      ),
                    )
                  : SelectableText(result, style: theme.textTheme.bodySmall),
            ),
          ],
        ),
      ),
    );
  }
}
