/// The in-app half of secure_app: a redacting logger, device integrity checks,
/// screen protection, and a policy that turns a detection into a decision.
///
/// This library imports Flutter, so it is for the app, not for the CLI. The
/// scanner lives in `package:secure_app/secure_app.dart`, which stays pure Dart
/// so `dart run secure_app` works without a Flutter toolchain.
///
/// ```dart
/// import 'package:secure_app/guard.dart';
///
/// final logger = SecureLogger(tag: 'checkout');
/// logger.info('charge started', data: {'card': '4111111111111111'});
/// // 2026-12-26T15:00:00.000 INFO [checkout] charge started {card: ********}
///
/// // Cover the output you did not write yourself: stray print and debugPrint.
/// void main() {
///   final guard = LogGuard(strict: !kReleaseMode);
///   guard.installDebugPrint();
///   guard.run(() => runApp(const App()));
/// }
///
/// final integrity = DeviceIntegrity(client: FlutterGuardClient());
/// final result = await integrity.isCompromised();
/// if (result.compromised) logger.warn(result.summary);
///
/// // Or state the response once and act on the decision:
/// final guard = ThreatGuard(
///   policy: ThreatPolicy.production().restrictFeature('transfer', when: {Threat.root, Threat.vpn}),
///   client: FlutterGuardClient(),
/// );
/// final decision = await guard.evaluate();
/// if (decision.blocked) return;
/// if (!decision.allows('transfer')) showSafeMode();
/// ```
library;

import 'src/guard/flutter_guard_client.dart';
import 'src/guard/guard_client.dart';

export 'redact.dart';
export 'src/guard/flutter_guard_client.dart';
export 'src/guard/guard_client.dart';
export 'src/guard/guarded_screen.dart';
export 'src/guard/integrity.dart';
export 'src/guard/log_guard.dart';
export 'src/guard/screen_guard.dart';
export 'src/guard/screen_protection.dart';
export 'src/guard/secure_logger.dart';
export 'src/guard/secure_screen.dart';
export 'src/guard/threat_decision.dart';
export 'src/guard/threat_guard.dart';
export 'src/guard/threat_policy.dart';
export 'src/guard/threat_report.dart';

/// The guard client backed by the plugin's method and event channels.
///
/// Pass it to [DeviceIntegrity] and [ScreenGuard]; in a unit test pass a fake
/// [GuardClient] instead and nothing native is needed.
GuardClient defaultGuardClient() => FlutterGuardClient();
