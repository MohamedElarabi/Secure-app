import 'dart:async';

import 'package:dio/dio.dart';
// ignore: deprecated_member_use
import 'package:flutter/material.dart';
import 'package:flutter_localizations/flutter_localizations.dart';
import 'package:secure_app/guard.dart';

import 'l10n.dart';

import 'guard/guard_dio_interceptor.dart';
import 'guard/policy.dart';
import 'guard/secure_app_guard.dart';
import 'secure_dio_logger.dart';

void main() {
  runApp(const DemoApp());
}

/// Where the gate is applied: to one screen, or to the whole app.
enum DemoScope { singleScreen, wholeApp }

/// The four switches and the language, as one listenable the demo rebuilds
/// from.
class DemoSettings extends ChangeNotifier {
  DemoSettings({DemoLanguage? language})
      : _language = language ??
            DemoLanguage.fromCode(
                WidgetsBinding.instance.platformDispatcher.locale.languageCode);

  bool _overlayProtection = true;
  bool _lockOnBackground = true;
  bool _askOnResume = true;
  DemoScope _scope = DemoScope.singleScreen;
  DemoLanguage _language;

  bool get overlayProtection => _overlayProtection;
  bool get lockOnBackground => _lockOnBackground;
  bool get askOnResume => _askOnResume;
  DemoScope get scope => _scope;
  DemoLanguage get language => _language;

  set language(DemoLanguage value) {
    if (_language == value) return;
    _language = value;
    notifyListeners();
  }

  set overlayProtection(bool value) {
    if (_overlayProtection == value) return;
    _overlayProtection = value;
    notifyListeners();
  }

  set lockOnBackground(bool value) {
    if (_lockOnBackground == value) return;
    _lockOnBackground = value;
    notifyListeners();
  }

  set askOnResume(bool value) {
    if (_askOnResume == value) return;
    _askOnResume = value;
    notifyListeners();
  }

  set scope(DemoScope value) {
    if (_scope == value) return;
    _scope = value;
    notifyListeners();
  }
}

class DemoApp extends StatefulWidget {
  const DemoApp({super.key, this.guardClient});

  /// Injected by the widget tests, so they never need a platform channel. In
  /// the real app this is null and the plugin's channels are used.
  final GuardClient? guardClient;

  @override
  State<DemoApp> createState() => _DemoAppState();
}

class _DemoAppState extends State<DemoApp> {
  final DemoSettings settings = DemoSettings();
  final GuardedScreenController gate = GuardedScreenController();

  /// The unlock question that is waiting for an answer, if any. It is drawn
  /// above the gate, because a dialog pushed through the navigator would sit
  /// under the cover and nobody could answer it.
  Completer<bool>? _pendingUnlock;

  late final GuardClient client = widget.guardClient ?? defaultGuardClient();
  late final Stream<bool> overlayEvents =
      ScreenGuard(client: client).onObscured;

  @override
  void dispose() {
    settings.dispose();
    gate.dispose();
    super.dispose();
  }

  /// The unlock question. It is the real one: `GuardedScreen` calls this on
  /// resume, a `true` uncovers the screen, anything else leaves it covered.
  Future<bool> askToUnlock() {
    final pending = Completer<bool>();
    setState(() => _pendingUnlock = pending);
    return pending.future;
  }

  void answerUnlock(bool accepted) {
    final pending = _pendingUnlock;
    setState(() => _pendingUnlock = null);
    if (pending != null && !pending.isCompleted) {
      pending.complete(accepted);
    }
  }

  /// One gate, driven by the switches. The whole-app mode uses this around the
  /// navigator; the one-screen mode uses it around the protected screen only.
  Widget guard(Widget child) => GuardedScreen(
        controller: gate,
        lockOnBackground: settings.lockOnBackground,
        unlockOnResume: !settings.askOnResume,
        onUnlockRequested: settings.askOnResume ? askToUnlock : null,
        obscured: settings.overlayProtection ? overlayEvents : null,
        obscuredCover: const OverlayNotice(),
        child: child,
      );

  @override
  Widget build(BuildContext context) {
    return AnimatedBuilder(
      animation: settings,
      builder: (context, _) => DemoLocale(
        strings: DemoStrings(settings.language),
        child: MaterialApp(
          title: 'secure_app demo',
          // The locale drives the text direction and Material's own words, so
          // Arabic is right-to-left everywhere, not only in the strings below.
          locale: Locale(settings.language.code),
          supportedLocales: const <Locale>[Locale('en'), Locale('ar')],
          // ignore: deprecated_member_use
          localizationsDelegates: GlobalMaterialLocalizations.delegates,
          theme: ThemeData(
            colorSchemeSeed: const Color(0xFF0B6E4F),
            useMaterial3: true,
            // If the app ships an Arabic face under this name it is used;
            // otherwise the platform's own Arabic font is, which is what a
            // phone does anyway.
            fontFamilyFallback: const <String>['NotoNaskhArabic'],
          ),
          // The README's MaterialApp.builder pattern: the gate wraps the whole
          // app, every route included, when the scope says so.
          builder: (context, child) {
            final content = child ?? const SizedBox.shrink();
            return Stack(
              fit: StackFit.expand,
              children: <Widget>[
                settings.scope == DemoScope.wholeApp ? guard(content) : content,
                if (_pendingUnlock != null)
                  UnlockPrompt(onAnswer: answerUnlock),
              ],
            );
          },
          home: DemoHomePage(
            client: client,
            settings: settings,
            gate: gate,
            overlayEvents: overlayEvents,
            askToUnlock: askToUnlock,
          ),
        ),
      ),
    );
  }
}

class DemoHomePage extends StatefulWidget {
  const DemoHomePage({
    super.key,
    required this.client,
    required this.settings,
    required this.gate,
    required this.overlayEvents,
    required this.askToUnlock,
  });

  final GuardClient client;
  final DemoSettings settings;
  final GuardedScreenController gate;
  final Stream<bool> overlayEvents;
  final Future<bool> Function() askToUnlock;

  @override
  State<DemoHomePage> createState() => _DemoHomePageState();
}

class _DemoHomePageState extends State<DemoHomePage>
    with WidgetsBindingObserver {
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
  GuardClient get _client => widget.client;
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
    WidgetsBinding.instance.addObserver(this);
    // The device reading happens at launch and again on every return to the
    // app, so turning USB debugging off in Settings changes what this shows
    // without a restart.
    unawaited(runIntegrityDemo());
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
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.resumed && !integrityRunning) {
      unawaited(runIntegrityDemo());
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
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
    final t = DemoLocale.of(context);
    return Scaffold(
      appBar: AppBar(
        title: Text(t('app.title')),
        actions: <Widget>[
          TextButton(
            onPressed: () => widget.settings.language =
                widget.settings.language == DemoLanguage.ar
                    ? DemoLanguage.en
                    : DemoLanguage.ar,
            child: Text(t.otherLanguageName),
          ),
        ],
      ),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          GateControls(
            settings: widget.settings,
            gate: widget.gate,
            onOpenProtected: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                builder: (_) => ProtectedScreen(
                  settings: widget.settings,
                  gate: widget.gate,
                  overlayEvents: widget.overlayEvents,
                  askToUnlock: widget.askToUnlock,
                ),
              ),
            ),
            onOpenUnprotected: () => Navigator.of(context).push(
              MaterialPageRoute<void>(
                  builder: (_) => const UnprotectedScreen()),
            ),
          ),
          DeveloperRow(
            result: integrityResult,
            running: integrityRunning,
            onRefresh: runIntegrityDemo,
          ),
          _Section(
            title: t('s1.title'),
            description: t('s1.desc'),
            action: FilledButton(
                onPressed: runLoggerDemo, child: Text(t('s1.button'))),
            result: loggerSink.lines.isEmpty
                ? t('s1.empty')
                : loggerSink.lines.join('\n'),
          ),
          _Section(
            title: t('s2.title'),
            description: t('s2.desc'),
            action: FilledButton(
                onPressed: runDioDemo, child: Text(t('s2.button'))),
            result: dioSink.lines.isEmpty
                ? t('s2.empty')
                : dioSink.lines.join('\n'),
          ),
          _Section(
            title: t('s3.title'),
            description: t('s3.desc'),
            action: FilledButton(
              onPressed: integrityRunning ? null : runIntegrityDemo,
              child: Text(integrityRunning ? t('s3.checking') : t('s3.button')),
            ),
            result: _integrityPanel(),
          ),
          _Section(
            title: t('s4.title'),
            description: t('s4.desc'),
            action: FilledButton(
              onPressed: toggleScreenGuard,
              child: Text(screen.isEnabled ? t('s4.disable') : t('s4.enable')),
            ),
            result:
                '${t('s4.state')}: ${screen.isEnabled ? t('s4.active') : t('s4.off')}\n'
                '${t('s4.screenshots')}: $screenshots',
          ),
          _Section(
            title: t('s5.title'),
            description: t('s5.desc'),
            action: FilledButton(
                onPressed: runGuardDemo, child: Text(t('s5.button'))),
            result: guardSink.lines.isEmpty
                ? t('s5.empty')
                : guardSink.lines.join('\n'),
          ),
          _Section(
            title: t('s7.title'),
            description: t('s7.desc'),
            action: Wrap(
              spacing: 8,
              runSpacing: 8,
              children: <Widget>[
                FilledButton(
                  onPressed: policyRunning ? null : runPolicyDemo,
                  child:
                      Text(policyRunning ? t('s7.evaluating') : t('s7.apply')),
                ),
                OutlinedButton(
                  onPressed: runScreenshotDemo,
                  child: Text(t('s7.simulate')),
                ),
              ],
            ),
            result: _policyPanel(),
            monospace: true,
          ),
          _Section(
            title: t('s8.title'),
            description: t('s8.desc'),
            action: FilledButton(
              onPressed: openProtectedScreen,
              child: Text(t('s8.open')),
            ),
            result: _protectionPanel(),
            monospace: true,
          ),
          _Section(
            title: t('s6.title'),
            description: t('s6.desc'),
            action: const SizedBox.shrink(),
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
    final t = DemoLocale.of(context);
    await Navigator.of(context).push<void>(MaterialPageRoute<void>(
      builder: (_) => SecureScreen(
        name: 'cardDetails',
        protection: screenProtection,
        child: Scaffold(
          appBar: AppBar(title: Text(t('card.title'))),
          body: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(t('card.number')),
                const SizedBox(height: 8),
                Text(t('card.cvv')),
                const SizedBox(height: 24),
                Text(t('card.body')),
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
    final t = DemoLocale.of(context);
    final lines = <String>[];
    if (policyDecisions.isEmpty) {
      lines.add(t('panel.noDecision'));
    }
    for (final entry in policyDecisions.entries) {
      final decision = entry.value;
      lines.add(entry.key.toUpperCase());
      if (decision.detected.isEmpty) {
        lines.add('  ${t('panel.nothingDetected')}');
      }
      for (final verdict in decision.detected) {
        final signals = verdict.signals.map((signal) => signal.name).join(', ');
        lines.add('  ${verdict.threat.id.padRight(16)}'
            '${verdict.action.name.padRight(9)}$signals');
      }
      for (final feature in decision.featureAvailability.entries) {
        lines.add('  ${feature.key.padRight(16)}'
            '${feature.value ? t('panel.available') : t('panel.offline')}');
      }
      for (final gap in decision.unchecked) {
        lines.add('  ${t('panel.notChecked')}: $gap');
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
    final t = DemoLocale.of(context);
    final screens = screenProtection.screens.toList()..sort();
    final yes = t('gate.yes');
    final no = t('gate.no');
    return '${t('panel.protecting')}: ${screenProtection.isProtecting ? yes : no}\n'
        '${t('panel.flagOn')}: ${screenProtection.isEnabled ? yes : no}\n'
        '${t('panel.screens')}: ${screens.isEmpty ? t('panel.none') : screens.join(', ')}\n'
        '${t('panel.wholeApp')}: ${screen.isEnabled ? t('gate.on') : t('gate.off')}';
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
    final t = DemoLocale.of(context);
    final result = integrityResult;
    if (result == null) return t('panel.notCheckedYet');
    final buffer = StringBuffer();
    if (result.compromised) {
      buffer.writeln(t('panel.compromised'));
    } else if (result.signals.isNotEmpty) {
      // Developer options and USB debugging land here: real findings, and not
      // a compromise, so the panel must not say the device looks clean.
      buffer.writeln(t('panel.noCompromise'));
    } else if (result.unavailable.isNotEmpty) {
      buffer.writeln(t('panel.notFullyChecked'));
    } else {
      buffer.writeln(t('panel.clean'));
    }
    buffer.writeln(
        '${t('panel.sources')}: ${result.sources.isEmpty ? t('panel.none') : result.sources.join(', ')}');
    for (final signal in result.signals) {
      buffer.writeln('  ${t('panel.signal')}: '
          '${signal.name} [${signal.source}] ${signal.detail}');
    }
    for (final gap in result.unavailable) {
      buffer.writeln('  ${t('panel.notChecked')}: $gap');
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

/// What the demo shows when another app is drawn over it: the screen goes
/// opaque and says so in words, so a recording shows the package explaining
/// why the taps stopped landing.
class OverlayNotice extends StatelessWidget {
  const OverlayNotice({super.key});

  static const Key noticeKey = ValueKey<String>('demo.overlayNotice');

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final t = DemoLocale.of(context);
    final dark = theme.brightness == Brightness.dark;
    return ColoredBox(
      key: noticeKey,
      color: dark ? const Color(0xFF121212) : const Color(0xFFFFFFFF),
      child: Center(
        child: Padding(
          padding: const EdgeInsets.all(24),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: <Widget>[
              Icon(Icons.layers_clear,
                  size: 48, color: theme.colorScheme.error),
              const SizedBox(height: 12),
              Text(
                t('overlay.title'),
                textAlign: TextAlign.center,
                style: theme.textTheme.titleMedium,
              ),
              const SizedBox(height: 8),
              Text(
                t('overlay.body'),
                textAlign: TextAlign.center,
                style: theme.textTheme.bodyMedium,
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// The controls: the four switches, the scope, the live state, and the way into
/// the two screens.
class GateControls extends StatelessWidget {
  const GateControls({
    super.key,
    required this.settings,
    required this.gate,
    required this.onOpenProtected,
    required this.onOpenUnprotected,
  });

  final DemoSettings settings;
  final GuardedScreenController gate;
  final VoidCallback onOpenProtected;
  final VoidCallback onOpenUnprotected;

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final t = DemoLocale.of(context);
    return Card(
      margin: const EdgeInsets.only(bottom: 16),
      child: Padding(
        padding: const EdgeInsets.all(16),
        child: AnimatedBuilder(
          animation: Listenable.merge(<Listenable>[settings, gate]),
          builder: (context, _) {
            final covered = gate.isCovered;
            return Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: <Widget>[
                Text(t('gate.title'), style: theme.textTheme.titleMedium),
                const SizedBox(height: 4),
                Text(t('gate.blurb'), style: theme.textTheme.bodySmall),
                const SizedBox(height: 8),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(t('gate.overlay')),
                  subtitle: Text(t('gate.overlaySub')),
                  value: settings.overlayProtection,
                  onChanged: (value) => settings.overlayProtection = value,
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(t('gate.lock')),
                  subtitle: Text(t('gate.lockSub')),
                  value: settings.lockOnBackground,
                  onChanged: (value) => settings.lockOnBackground = value,
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: Text(t('gate.ask')),
                  subtitle: Text(t('gate.askSub')),
                  value: settings.askOnResume,
                  onChanged: (value) => settings.askOnResume = value,
                ),
                const SizedBox(height: 8),
                Text(t('gate.scope'), style: theme.textTheme.labelLarge),
                const SizedBox(height: 8),
                SegmentedButton<DemoScope>(
                  showSelectedIcon: false,
                  segments: <ButtonSegment<DemoScope>>[
                    ButtonSegment<DemoScope>(
                      value: DemoScope.singleScreen,
                      label: Text(t('gate.scopeSingle')),
                    ),
                    ButtonSegment<DemoScope>(
                      value: DemoScope.wholeApp,
                      label: Text(t('gate.scopeWhole')),
                    ),
                  ],
                  selected: <DemoScope>{settings.scope},
                  onSelectionChanged: (selection) =>
                      settings.scope = selection.first,
                ),
                const SizedBox(height: 16),
                Container(
                  width: double.infinity,
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: covered
                        ? theme.colorScheme.errorContainer
                        : theme.colorScheme.surfaceContainerHighest,
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: <Widget>[
                      Text(
                        '${t('gate.locked')}: ${gate.isLocked ? t('gate.yes') : t('gate.no')}'
                        '    ${t('gate.obscured')}: ${gate.isObscured ? t('gate.yes') : t('gate.no')}',
                        style: theme.textTheme.titleSmall,
                      ),
                      const SizedBox(height: 4),
                      Text(
                        '${t('gate.overlayWord')} ${settings.overlayProtection ? t('gate.on') : t('gate.off')} · '
                        '${t('gate.lockWord')} ${settings.lockOnBackground ? t('gate.on') : t('gate.off')} · '
                        '${t('gate.askWord')} ${settings.askOnResume ? t('gate.on') : t('gate.off')} · '
                        '${settings.scope == DemoScope.singleScreen ? t('gate.scopeSingleWord') : t('gate.scopeWholeWord')}',
                        style: theme.textTheme.bodySmall,
                      ),
                    ],
                  ),
                ),
                const SizedBox(height: 12),
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  children: <Widget>[
                    FilledButton.icon(
                      onPressed: onOpenProtected,
                      icon: const Icon(Icons.lock_outline),
                      label: Text(t('gate.openProtected')),
                    ),
                    OutlinedButton.icon(
                      onPressed: onOpenUnprotected,
                      icon: const Icon(Icons.lock_open),
                      label: Text(t('gate.openUnprotected')),
                    ),
                  ],
                ),
              ],
            );
          },
        ),
      ),
    );
  }
}

/// What the device reports for developer options and USB debugging, read from
/// the real integrity result.
class DeveloperRow extends StatelessWidget {
  const DeveloperRow({
    super.key,
    required this.result,
    required this.running,
    required this.onRefresh,
  });

  final DeviceIntegrityResult? result;
  final bool running;
  final Future<void> Function() onRefresh;

  String _word(bool? value, DemoStrings t) {
    if (value == null) return t('dev.notRead');
    return value ? t('dev.on') : t('dev.off');
  }

  @override
  Widget build(BuildContext context) {
    final t = DemoLocale.of(context);
    final result = this.result;
    final findings = result == null
        ? const <String>[]
        : result.signals
            .where((signal) => DeviceIntegrityResult.informationalSignals
                .contains(signal.name))
            .map((signal) => signal.name)
            .toList();
    return _Section(
      title: t('dev.title'),
      description: t('dev.description'),
      action: FilledButton(
        onPressed: running ? null : () => onRefresh(),
        child: Text(running ? t('dev.reading') : t('dev.button')),
      ),
      result:
          '${t('dev.developerOptions')}: ${_word(result?.developerOptions, t)}\n'
          '${t('dev.usbDebugging')}: ${_word(result?.usbDebugging, t)}\n'
          '${t('dev.finding')}: ${findings.isEmpty ? t('dev.none') : 'Threat.developer (${findings.join(', ')})'}',
      monospace: true,
    );
  }
}

/// The screen with something worth hiding, guarded on its own in one-screen
/// mode.
class ProtectedScreen extends StatelessWidget {
  const ProtectedScreen({
    super.key,
    required this.settings,
    required this.gate,
    required this.overlayEvents,
    required this.askToUnlock,
  });

  final DemoSettings settings;
  final GuardedScreenController gate;
  final Stream<bool> overlayEvents;
  final Future<bool> Function() askToUnlock;

  @override
  Widget build(BuildContext context) {
    final t = DemoLocale.of(context);
    final screen = Scaffold(
      appBar: AppBar(title: Text(t('protected.title'))),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          const SensitiveDetails(),
          const SizedBox(height: 16),
          Text(
            settings.scope == DemoScope.wholeApp
                ? t('protected.whole')
                : t('protected.single'),
            style: Theme.of(context).textTheme.bodySmall,
          ),
        ],
      ),
    );
    if (settings.scope == DemoScope.wholeApp) {
      // The app-level guard in DemoApp.build already covers this route.
      return screen;
    }
    return AnimatedBuilder(
      animation: settings,
      builder: (context, _) => GuardedScreen(
        controller: gate,
        lockOnBackground: settings.lockOnBackground,
        unlockOnResume: !settings.askOnResume,
        onUnlockRequested: settings.askOnResume ? askToUnlock : null,
        obscured: settings.overlayProtection ? overlayEvents : null,
        obscuredCover: const OverlayNotice(),
        child: screen,
      ),
    );
  }
}

/// The same data on a screen that is not guarded, so the difference is visible
/// by navigating.
class UnprotectedScreen extends StatelessWidget {
  const UnprotectedScreen({super.key});

  @override
  Widget build(BuildContext context) {
    final t = DemoLocale.of(context);
    return Scaffold(
      appBar: AppBar(title: Text(t('unprotected.title'))),
      body: ListView(
        padding: const EdgeInsets.all(16),
        children: <Widget>[
          const SensitiveDetails(),
          const SizedBox(height: 16),
          Text(
            t('unprotected.body'),
            style: Theme.of(context).textTheme.bodySmall,
          ),
        ],
      ),
    );
  }
}

/// The thing worth hiding, on both screens.
class SensitiveDetails extends StatelessWidget {
  const SensitiveDetails({super.key});

  @override
  Widget build(BuildContext context) {
    final t = DemoLocale.of(context);
    return Column(
      children: <Widget>[
        Card(
          child: ListTile(
            leading: const Icon(Icons.credit_card),
            title: Text(t('sensitive.card')),
            subtitle: Text(t('sensitive.cardValue')),
          ),
        ),
        Card(
          child: ListTile(
            leading: const Icon(Icons.account_balance_wallet_outlined),
            title: Text(t('sensitive.balance')),
            subtitle: Text(t('sensitive.balanceValue')),
          ),
        ),
        Card(
          child: ListTile(
            leading: const Icon(Icons.swap_horiz),
            title: Text(t('sensitive.transfer')),
            subtitle: Text(t('sensitive.transferValue')),
          ),
        ),
      ],
    );
  }
}

/// The unlock question, drawn above the gate so it can be answered while the
/// screen underneath is covered.
class UnlockPrompt extends StatelessWidget {
  const UnlockPrompt({super.key, required this.onAnswer});

  final void Function(bool accepted) onAnswer;

  @override
  Widget build(BuildContext context) {
    final t = DemoLocale.of(context);
    final theme = Theme.of(context);
    return Material(
      color: const Color(0x8A000000),
      child: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 420),
          child: Card(
            margin: const EdgeInsets.all(24),
            child: Padding(
              padding: const EdgeInsets.all(20),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: <Widget>[
                  Text(t('unlock.title'), style: theme.textTheme.titleLarge),
                  const SizedBox(height: 8),
                  Text(t('unlock.body')),
                  const SizedBox(height: 16),
                  Align(
                    alignment: AlignmentDirectional.centerEnd,
                    child: Wrap(
                      spacing: 8,
                      runSpacing: 8,
                      children: <Widget>[
                        TextButton(
                          onPressed: () => onAnswer(false),
                          child: Text(t('unlock.stay')),
                        ),
                        FilledButton(
                          onPressed: () => onAnswer(true),
                          child: Text(t('unlock.unlock')),
                        ),
                      ],
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}
