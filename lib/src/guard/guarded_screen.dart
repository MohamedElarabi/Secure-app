/// A screen that covers itself when the app is not in front, and unlocks with
/// whatever the app uses to prove it is the owner.
///
/// [SecureScreen] turns the platform flag on and off and renders nothing. This
/// is the other half: it draws the cover, follows the app lifecycle, and asks
/// the app to unlock.
library;

import 'dart:async';

import 'package:flutter/widgets.dart';

import 'screen_protection.dart';

/// Whether the guarded screen is locked right now.
///
/// The widget listens to it, and the app can drive it: `lock()` when a session
/// times out, `unlock()` after its own biometric prompt succeeded.
///
/// It also carries the obscured state, which is not the app's decision: the
/// platform reports another window drawn over ours, and the screen is covered
/// for as long as that is true.
class GuardedScreenController extends ChangeNotifier {
  GuardedScreenController({bool locked = false}) : _locked = locked;

  bool _locked;
  bool _obscured = false;

  bool get isLocked => _locked;

  /// True while another app's window is drawn over ours. Set by
  /// [GuardedScreen] from the platform; an app can read it to show its own
  /// warning, and can set it when it has its own way of knowing.
  bool get isObscured => _obscured;

  /// True when the screen is covered for any reason: locked by the app, or
  /// obscured by another window.
  bool get isCovered => _locked || _obscured;

  /// Covers the screen while an overlay is over it, and uncovers it when the
  /// overlay is gone. Does not lock: an obscured screen comes back by itself.
  void setObscured(bool value) {
    if (_obscured == value) return;
    _obscured = value;
    notifyListeners();
  }

  /// Covers the screen. Safe to call when it is already locked.
  void lock() {
    if (_locked) return;
    _locked = true;
    notifyListeners();
  }

  /// Uncovers the screen. Safe to call when it is already unlocked, and does
  /// not uncovers a screen that is obscured: the overlay still has to go.
  void unlock() {
    if (!_locked) return;
    _locked = false;
    notifyListeners();
  }
}

/// Wraps a screen and covers it while [controller] says it is locked.
///
/// ```dart
/// final gate = GuardedScreenController();
///
/// GuardedScreen(
///   controller: gate,
///   onUnlockRequested: () async => await localAuth.authenticate(...),
///   protection: protection,      // optional: also turn on the platform flag
///   name: 'cardDetails',
///   child: const CardDetailsPage(),
/// );
/// ```
///
/// The child stays in the tree while the cover is up, so a form does not lose
/// what the user typed. Input and semantics are switched off underneath the
/// cover, and the cover itself is opaque, so nothing shows through.
///
/// While another app's window is drawn over the screen (Android reports this;
/// iOS has no equivalent) the screen is covered and input is refused, exactly
/// as when it is locked, and it uncovers itself when the overlay goes away.
///
/// On resume the screen locks again by default only if it was locked before, so
/// a developer who unlocks once is not asked again every time the app comes
/// back. Pass `unlockOnResume: true` for a gate that should always ask again.
class GuardedScreen extends StatefulWidget {
  const GuardedScreen({
    super.key,
    required this.controller,
    required this.child,
    this.cover,
    this.protection,
    this.name,
    this.onUnlockRequested,
    this.lockOnBackground = true,
    this.unlockOnResume = false,
    this.onError,
    this.obscured,
    this.obscuredCover,
  });

  /// Key on the default cover, so a test can tell whether the screen is
  /// covered without depending on what the cover is made of.
  static const Key defaultCoverKey = ValueKey<String>('secure_app.cover');

  final GuardedScreenController controller;

  final Widget child;

  /// Replaces the default opaque cover. Whatever is passed here must be opaque:
  /// a translucent cover is a screenshot of the content with a tint over it.
  final Widget? cover;

  /// When given, the platform flag is turned on while the screen is in the
  /// tree, so the app switcher and screenshots are handled by the platform too.
  final ScreenProtection? protection;

  /// The name this screen uses in [protection].
  final String? name;

  /// Asked on resume when the screen is locked. Return true when the user
  /// proved they are the owner; anything else leaves the screen covered.
  final Future<bool> Function()? onUnlockRequested;

  /// Lock when the app goes to the background or loses focus.
  final bool lockOnBackground;

  /// Unlock on resume without asking. Only for screens with nothing private.
  final bool unlockOnResume;

  /// Called when [onUnlockRequested] throws, so a broken biometric prompt is
  /// visible instead of looking like a failed unlock.
  final void Function(Object error)? onError;

  /// Another app's window over ours, as a stream of true/false. Defaults to
  /// [protection]'s client when a protection is passed, so the usual wiring
  /// needs nothing here. Pass it to inject the signal in a test, or to feed the
  /// gate from a source of the app's own.
  final Stream<bool>? obscured;

  /// Replaces the cover used while obscured. Defaults to [cover].
  final Widget? obscuredCover;

  @override
  State<GuardedScreen> createState() => _GuardedScreenState();
}

class _GuardedScreenState extends State<GuardedScreen>
    with WidgetsBindingObserver {
  bool _asking = false;
  StreamSubscription<bool>? _obscuredSub;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    widget.controller.addListener(_onControllerChanged);
    final protection = widget.protection;
    final name = widget.name;
    if (protection != null && name != null) {
      unawaited(protection.enter(name).catchError(_reportError));
    }
    _listenObscured();
  }

  /// Follows the obscured signal, and clears it when the screen goes away so a
  /// stale true cannot outlive the widget that owned it.
  void _listenObscured() {
    unawaited(_obscuredSub?.cancel());
    _obscuredSub = null;
    final stream = widget.obscured ?? widget.protection?.guard.onObscured;
    if (stream == null) return;
    _obscuredSub = stream.listen(
      widget.controller.setObscured,
      onError: _reportError,
    );
  }

  @override
  void didUpdateWidget(GuardedScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.controller != widget.controller) {
      oldWidget.controller.removeListener(_onControllerChanged);
      widget.controller.addListener(_onControllerChanged);
    }
    final oldProtection = oldWidget.protection;
    final oldName = oldWidget.name;
    if (oldProtection != null &&
        oldName != null &&
        (oldProtection != widget.protection || oldName != widget.name)) {
      unawaited(oldProtection.leave(oldName).catchError(_reportError));
    }
    final protection = widget.protection;
    final name = widget.name;
    if (protection != null &&
        name != null &&
        (oldProtection != protection || oldName != name)) {
      unawaited(protection.enter(name).catchError(_reportError));
    }
    if (oldWidget.obscured != widget.obscured ||
        oldWidget.protection != widget.protection) {
      _listenObscured();
    }
  }

  @override
  void dispose() {
    unawaited(_obscuredSub?.cancel());
    _obscuredSub = null;
    // The listener goes before the flag is cleared: a notify while this state
    // is unmounting would try to rebuild a widget that is already gone.
    widget.controller.removeListener(_onControllerChanged);
    widget.controller.setObscured(false);
    final protection = widget.protection;
    final name = widget.name;
    if (protection != null && name != null) {
      unawaited(protection.leave(name).catchError(_reportError));
    }
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  void _onControllerChanged() {
    if (mounted) setState(() {});
  }

  void _reportError(Object error) => widget.onError?.call(error);

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    switch (state) {
      case AppLifecycleState.inactive:
      case AppLifecycleState.hidden:
      case AppLifecycleState.paused:
        if (widget.lockOnBackground) widget.controller.lock();
      case AppLifecycleState.resumed:
        _onResumed();
      case AppLifecycleState.detached:
        break;
    }
  }

  Future<void> _onResumed() async {
    if (!widget.controller.isLocked) return;
    if (widget.unlockOnResume) {
      widget.controller.unlock();
      return;
    }
    final ask = widget.onUnlockRequested;
    if (ask == null || _asking) return;
    _asking = true;
    try {
      final unlocked = await ask();
      if (unlocked) widget.controller.unlock();
    } catch (error) {
      _reportError(error);
    } finally {
      _asking = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    final locked = widget.controller.isLocked;
    final obscured = widget.controller.isObscured;
    final covered = locked || obscured;
    return Stack(
      fit: StackFit.expand,
      children: <Widget>[
        // The child stays alive so its state survives the lock, but it cannot
        // be touched or read while the cover is up.
        IgnorePointer(
          ignoring: covered,
          child: ExcludeSemantics(excluding: covered, child: widget.child),
        ),
        if (covered)
          Positioned.fill(
            child: obscured && !locked
                ? (widget.obscuredCover ??
                    widget.cover ??
                    const _DefaultCover())
                : (widget.cover ?? const _DefaultCover()),
          ),
      ],
    );
  }
}

/// The cover used when the app does not pass one: an opaque surface, so the
/// content underneath is not visible even for one frame.
class _DefaultCover extends StatelessWidget {
  const _DefaultCover();

  @override
  Widget build(BuildContext context) {
    final dark = MediaQuery.platformBrightnessOf(context) == Brightness.dark;
    return ColoredBox(
      key: GuardedScreen.defaultCoverKey,
      color: dark ? const Color(0xFF121212) : const Color(0xFFFFFFFF),
      child: const SizedBox.expand(),
    );
  }
}
