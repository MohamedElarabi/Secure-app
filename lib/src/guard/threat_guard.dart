/// Runs the checks the guard library already has and applies a [ThreatPolicy]
/// to the result.
///
/// This is the one object an app needs: give it a policy, ask it for a
/// decision, and act on the decision instead of on individual signals.
library;

import 'dart:async';

import 'guard_client.dart';
import 'integrity.dart';
import 'screen_guard.dart';
import 'threat_decision.dart';
import 'threat_policy.dart';
import 'threat_report.dart';

/// Detects what it can, and says what the app should do about it.
///
/// ```dart
/// final guard = ThreatGuard(
///   policy: ThreatPolicy.production().restrictFeature('transfer', when: {Threat.root, Threat.vpn}),
///   client: defaultGuardClient(),
/// );
///
/// final decision = await guard.evaluate();
/// if (decision.blocked) return showBlocked(decision);
/// if (!decision.allows('transfer')) return showSafeMode();
/// ```
///
/// Nothing here decides on its own: every outcome comes from the policy, so a
/// test can swap the policy and the client and check the same code path.
class ThreatGuard {
  ThreatGuard({
    required this.policy,
    this.client,
    Map<String, Threat>? signalThreats,
    this.extraSignals = const <IntegritySignal>[],
    this.trackScreenshots = true,
  }) : signalThreats = <String, Threat>{
          ...defaultSignalThreats,
          ...?signalThreats,
        };

  final ThreatPolicy policy;

  /// Null when the app wants the Dart-side checks only.
  final GuardClient? client;

  /// Signal name to threat, added to [defaultSignalThreats]. A name that is in
  /// neither is filed under [Threat.integrity] and kept in the report.
  final Map<String, Threat> signalThreats;

  /// Signals from the app's own detectors, on top of whatever [client] reports.
  ///
  /// This is how a threat the app declared itself reaches a decision: emit an
  /// [IntegritySignal] whose name is mapped in [signalThreats], and the policy
  /// decides about it like any other.
  final List<IntegritySignal> extraSignals;

  /// Whether a screenshot notification counts as a threat until
  /// [clearScreenshots] is called. On by default: a screenshot cannot be
  /// undone, and the session is the thing that stays compromised.
  final bool trackScreenshots;

  bool _screenshotSeen = false;
  bool _recordingSeen = false;
  String _screenshotDetail = '';
  String _recordingDetail = '';

  final List<StreamController<ThreatDecision>> _watchers =
      <StreamController<ThreatDecision>>[];

  /// True once a screenshot has been seen in this session.
  bool get screenshotSeen => _screenshotSeen;

  /// Forgets screenshots and screen-recording events seen so far.
  void clearScreenshots() {
    _screenshotSeen = false;
    _recordingSeen = false;
    _screenshotDetail = '';
    _recordingDetail = '';
  }

  /// Reports a screenshot the app saw through its own path.
  ///
  /// The platform channel is one way to learn about a screenshot; a custom
  /// native module, a desktop window manager or a test are others. This records
  /// it like an event from the channel, and pushes a new decision to every
  /// [watch] listener.
  Future<void> reportScreenshot({String detail = ''}) {
    _screenshotSeen = true;
    _screenshotDetail = detail;
    return _emit();
  }

  /// Reports screen recording or mirroring the app saw through its own path.
  Future<void> reportScreenRecording({String detail = ''}) {
    _recordingSeen = true;
    _recordingDetail = detail;
    return _emit();
  }

  /// One decision, to every listener that is listening right now.
  Future<void> _emit() async {
    if (_watchers.isEmpty) {
      return;
    }
    final decision = await evaluate();
    for (final watcher
        in List<StreamController<ThreatDecision>>.of(_watchers)) {
      if (!watcher.isClosed) {
        watcher.add(decision);
      }
    }
  }

  /// Runs every check that can run, and applies [policy].
  ///
  /// A source that cannot answer lands in [ThreatDecision.unchecked] instead of
  /// counting as clean, so an app can tell "nothing found" from "nothing
  /// looked".
  Future<ThreatDecision> evaluate() async {
    // The session flags are read now, not after the checks: a screenshot
    // reported while the device checks are still running belongs to the next
    // decision, not to this one.
    final screenshotSeen = trackScreenshots && _screenshotSeen;
    final screenshotDetail = _screenshotDetail;
    final recordingSeen = _recordingSeen;
    final recordingDetail = _recordingDetail;

    final report = ThreatReport(signalThreats: signalThreats);
    report.addAll(extraSignals);
    final integrity = DeviceIntegrity(client: client);

    final device = await integrity.isCompromised();
    report.addAll(device.signals);
    report.addUnchecked(device.unavailable);

    final vpn = await integrity.isVpnActive();
    report.addAll(vpn.signals);
    report.addUnchecked(vpn.unavailable);

    final screen = client;
    if (screen == null) {
      report.addUnchecked(<String>[
        'screen recording: no client was configured',
      ]);
    } else {
      try {
        final captured = await ScreenGuard(client: screen).isScreenCaptured();
        if (captured == true) {
          report.mark(
            Threat.screenRecording,
            source: 'native',
            detail: 'the screen is being captured',
          );
        } else if (captured == null) {
          report.addUnchecked(<String>[
            'screen recording: the platform cannot say',
          ]);
        }
      } on Object catch (error) {
        report.addUnchecked(<String>['screen recording: $error']);
      }
    }

    if (screenshotSeen) {
      report.mark(
        Threat.screenshot,
        source: 'native',
        detail: screenshotDetail.isEmpty
            ? 'a screenshot was taken in this session'
            : screenshotDetail,
      );
    }
    if (recordingSeen) {
      report.mark(
        Threat.screenRecording,
        source: 'native',
        detail: recordingDetail.isEmpty
            ? 'screen recording started in this session'
            : recordingDetail,
      );
    }

    return ThreatDecision.of(policy: policy, report: report);
  }

  /// A decision now, and a new one each time a screenshot or a recording is
  /// reported, from the platform channel or through [reportScreenshot].
  ///
  /// Cancelling the subscription stops the listener; nothing else to dispose.
  /// Several listeners can watch the same guard.
  Stream<ThreatDecision> watch() {
    StreamSubscription<ScreenshotEvent>? events;
    late final StreamController<ThreatDecision> controller;
    controller = StreamController<ThreatDecision>(
      onListen: () async {
        _watchers.add(controller);
        controller.add(await evaluate());
        final guard = client;
        if (guard == null) {
          return;
        }
        events = guard.screenshots.listen((event) async {
          if (!trackScreenshots) {
            return;
          }
          if (event.type == 'screen-recording') {
            _recordingSeen = true;
          } else {
            _screenshotSeen = true;
          }
          await _emit();
        });
      },
      onCancel: () async {
        _watchers.remove(controller);
        await events?.cancel();
        events = null;
      },
    );
    return controller.stream;
  }
}
