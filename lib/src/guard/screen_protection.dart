/// Protecting the screens that need it, instead of the whole app.
///
/// [ScreenGuard] switches the platform flag on and off. This keeps track of
/// which screens asked for it, so a card screen can turn it on in `initState`
/// and off in `dispose` without a second screen's protection being switched off
/// underneath it.
library;

import 'dart:async';

import 'screen_guard.dart';

/// Named screens, and whether the platform flag is on because of them.
///
/// ```dart
/// final protection = ScreenProtection(guard: ScreenGuard(client: defaultGuardClient()));
///
/// await protection.enter('cardDetails');   // FLAG_SECURE on, cover on
/// await protection.enter('transfer');      // still on: two screens want it
/// await protection.leave('cardDetails');   // still on: transfer still wants it
/// await protection.leave('transfer');      // now off
/// ```
///
/// The names are the app's own: the package keeps no list of screens and does
/// not care what they are called. Entering a screen twice is one protection, so
/// a rebuild or a hot reload cannot leave the flag stuck on.
///
/// Use this or [ScreenGuard] directly, not both: this one owns the on/off state
/// it reads, and a direct `guard.enable()` would be switched off again the next
/// time the last protected screen leaves.
class ScreenProtection {
  ScreenProtection({required this.guard});

  final ScreenGuard guard;

  final Set<String> _screens = <String>{};
  final StreamController<bool> _changes = StreamController<bool>.broadcast();

  /// Queued platform work, so two screens changing at once cannot land out of
  /// order and leave the flag on with nothing protecting it.
  Future<void> _queue = Future<void>.value();

  /// Emits `true` when the first screen starts protecting and `false` when the
  /// last one leaves, so a widget can show a lock without polling.
  Stream<bool> get changes => _changes.stream;

  /// The screens that asked for protection right now.
  Set<String> get screens => Set<String>.unmodifiable(_screens);

  /// True while at least one screen is protected.
  bool get isProtecting => _screens.isNotEmpty;

  /// True when [screen] is one of the protected screens.
  bool protects(String screen) => _screens.contains(screen);

  /// Whether the platform flag is on. Comes from [guard], not from the screen
  /// list: a failed platform call leaves this false while the list is not.
  bool get isEnabled => guard.isEnabled;

  /// Protects [screen]. The platform call is made when the first screen asks.
  Future<void> enter(String screen) {
    _check(screen);
    _screens.add(screen);
    _notify();
    return _reconcile();
  }

  /// Releases [screen]. The platform flag goes off only when no other protected
  /// screen is left, and leaving a screen that was never entered does nothing.
  Future<void> leave(String screen) {
    if (!_screens.remove(screen)) {
      return Future<void>.value();
    }
    _notify();
    return _reconcile();
  }

  /// Releases every screen, and turns the platform flag off.
  Future<void> releaseAll() {
    _screens.clear();
    _notify();
    return _reconcile();
  }

  /// Closes [changes]. Nothing else to dispose: the platform calls are already
  /// done by the time the last screen leaves.
  Future<void> dispose() => _changes.close();

  void _notify() {
    if (!_changes.isClosed) {
      _changes.add(_screens.isNotEmpty);
    }
  }

  static void _check(String screen) {
    if (screen.trim().isEmpty) {
      throw ArgumentError.value(screen, 'screen', 'a screen needs a name');
    }
  }

  Future<void> _reconcile() {
    final next = _queue.then((_) async {
      final wanted = _screens.isNotEmpty;
      if (wanted && !guard.isEnabled) {
        await guard.enable();
      } else if (!wanted && guard.isEnabled) {
        await guard.disable();
      }
    });
    // Keep the chain alive after a failure, so one bad platform call does not
    // stop every later screen from being protected.
    _queue = next.catchError((Object _) {});
    return next;
  }
}
