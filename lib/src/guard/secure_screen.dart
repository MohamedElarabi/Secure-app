/// A widget that protects the screen it wraps, and releases it on the way out.
library;

import 'dart:async';

import 'package:flutter/widgets.dart';

import 'screen_protection.dart';

/// Protects one screen for as long as it is in the tree.
///
/// ```dart
/// Navigator.of(context).push(MaterialPageRoute<void>(
///   builder: (_) => SecureScreen(
///     name: 'cardDetails',
///     protection: protection,
///     child: const CardDetailsPage(),
///   ),
/// ));
/// ```
///
/// The protection goes on in `initState` and comes off in `dispose`, so the
/// screen underneath gets its own state back when this one is popped. Two
/// protected screens on the stack both count, and the flag stays on until the
/// last one leaves.
class SecureScreen extends StatefulWidget {
  const SecureScreen({
    super.key,
    required this.name,
    required this.protection,
    required this.child,
    this.onError,
  });

  /// The app's own name for this screen. It is what [ScreenProtection.screens]
  /// reports, and what a log line says.
  final String name;

  final ScreenProtection protection;

  final Widget child;

  /// Called when the platform refuses to change the flag, which is rare but is
  /// not something to swallow: a screen that believes it is protected and is
  /// not is worse than one that says it failed.
  final void Function(Object error)? onError;

  @override
  State<SecureScreen> createState() => _SecureScreenState();
}

class _SecureScreenState extends State<SecureScreen> {
  @override
  void initState() {
    super.initState();
    _run(widget.protection.enter(widget.name));
  }

  @override
  void didUpdateWidget(SecureScreen oldWidget) {
    super.didUpdateWidget(oldWidget);
    if (oldWidget.name != widget.name ||
        oldWidget.protection != widget.protection) {
      _run(oldWidget.protection.leave(oldWidget.name));
      _run(widget.protection.enter(widget.name));
    }
  }

  @override
  void dispose() {
    _run(widget.protection.leave(widget.name));
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.child;

  void _run(Future<void> work) {
    unawaited(work.catchError((Object error) {
      widget.onError?.call(error);
    }));
  }
}
