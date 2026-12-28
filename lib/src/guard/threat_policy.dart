/// What the app does about a threat: one table, per environment.
///
/// The rest of the guard library detects and reports. This decides. An app
/// states its policy once, near `main`, instead of threading `kReleaseMode`
/// checks through every screen that shows something sensitive.
///
/// Four environments come with defaults ([ThreatPolicy.production],
/// [ThreatPolicy.staging], [ThreatPolicy.test], [ThreatPolicy.development]).
/// [ThreatPolicy.custom] and [ThreatPolicy.fromJson] build one from scratch, for
/// an environment this package has never heard of.
library;

/// What an app does when a threat is detected.
///
/// The order is the order of escalation: [allow], then [log], then [warn], then
/// [restrict], then [block]. `ThreatAction.index` compares two.
enum ThreatAction {
  /// Nothing. The threat is still in the decision, so a log can carry it, but
  /// the app does not change behaviour.
  allow,

  /// Record it. Nothing the user sees changes.
  log,

  /// Tell the user, and carry on.
  warn,

  /// Keep the app open and take the features named for this threat offline.
  restrict,

  /// Stop the app.
  block;

  /// The action with this name, or null.
  static ThreatAction? byName(String name) {
    for (final action in values) {
      if (action.name == name) {
        return action;
      }
    }
    return null;
  }
}

/// A class of thing that can be wrong with the device or the app.
///
/// The nine this package knows about are [values], and they are what the guard
/// detects and what the defaults name. The list is not closed: an app can
/// declare its own with the constructor and use it like any other threat.
///
/// ```dart
/// const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');
/// ```
///
/// Two threats are the same threat when their [id] is the same, so a value you
/// construct matches the one the plugin reports and the one in a config file,
/// and a `Map<Threat, ...>` behaves the way a map over an enum would.
class Threat {
  const Threat(this.id, this.label);

  /// Stable id, for JSON, logs and a config file. Identity is this string.
  final String id;

  /// How the threat reads inside a sentence.
  final String label;

  static const Threat root = Threat('root', 'root or jailbreak');
  static const Threat hooking = Threat('hooking', 'a hooking framework');
  static const Threat debugger = Threat('debugger', 'a debugger');
  static const Threat emulator = Threat('emulator', 'an emulator');
  static const Threat developer =
      Threat('developer', 'developer options or USB debugging');
  static const Threat vpn = Threat('vpn', 'a VPN');
  static const Threat screenshot = Threat('screenshot', 'a screenshot');
  static const Threat screenRecording =
      Threat('screen-recording', 'screen recording');
  static const Threat integrity = Threat('integrity', 'a tampered app');

  /// The threats this package ships. Not a limit: see [named].
  static const List<Threat> values = <Threat>[
    root,
    hooking,
    debugger,
    emulator,
    developer,
    vpn,
    screenshot,
    screenRecording,
    integrity,
  ];

  /// The built-in threat with this [id], or null when the id is not one of
  /// [values].
  static Threat? byId(String id) {
    for (final threat in values) {
      if (threat.id == id) {
        return threat;
      }
    }
    return null;
  }

  /// The built-in threat with this [id], or a new one with the id as its label.
  ///
  /// This is what a config file and a plugin payload go through: an id this
  /// package has never seen becomes a threat the app can still write a policy
  /// for, instead of being dropped.
  static Threat named(String id) => byId(id) ?? Threat(id, id);

  @override
  bool operator ==(Object other) => other is Threat && other.id == id;

  @override
  int get hashCode => id.hashCode;

  @override
  String toString() => id;
}

/// Which build the policy is for. The defaults differ by environment, which is
/// the point: a debugger is normal in development and on a QA device, and a
/// reason to stop in production.
///
/// A [ThreatPolicy.custom] policy is not limited to these names.
enum GuardEnvironment {
  production,
  staging,
  test,
  development;

  /// The environment with this name, or null.
  static GuardEnvironment? byName(String name) {
    for (final environment in values) {
      if (environment.name == name) {
        return environment;
      }
    }
    return null;
  }
}

/// The table: for each threat, what this build does about it.
///
/// ```dart
/// final policy = ThreatPolicy.production()
///     .withAction(Threat.vpn, ThreatAction.restrict)
///     .restrictFeature('transfer', when: {Threat.vpn, Threat.root});
///
/// final decision = await ThreatGuard(policy: policy, client: defaultGuardClient()).evaluate();
/// if (decision.blocked) return showBlockedScreen(decision);
/// if (!decision.allows('transfer')) return showSafeMode();
/// ```
///
/// A policy holds the threats it names and one [fallback] for the rest, so
/// adding a threat to this package never changes a policy silently: the new
/// threat gets the fallback, and the fallback is always readable on the policy.
class ThreatPolicy {
  ThreatPolicy({
    required this.name,
    required Map<Threat, ThreatAction> actions,
    this.fallback = ThreatAction.allow,
    Map<String, Set<Threat>> features = const <String, Set<Threat>>{},
  })  : actions = Map<Threat, ThreatAction>.unmodifiable(actions),
        features = Map<String, Set<Threat>>.unmodifiable(<String, Set<Threat>>{
          for (final entry in features.entries)
            entry.key: Set<Threat>.unmodifiable(entry.value),
        });

  /// A policy built from your own table, under your own environment name.
  ///
  /// [name] is what the decision and the summary call it, so it can be
  /// `staging-eu`, `pilot` or `on-call`, not only a [GuardEnvironment] value.
  ///
  /// [fallback] is what a threat the map does not name does. It defaults to
  /// [ThreatAction.allow], which means a policy that forgets a threat does not
  /// start blocking on it; pass [ThreatAction.block] or
  /// [ThreatAction.restrict] when a forgotten threat should fail closed. The
  /// fallback is never silent: it is on the policy, in [toJson] and in the
  /// decision's verdicts.
  factory ThreatPolicy.custom({
    required String name,
    required Map<Threat, ThreatAction> actions,
    ThreatAction fallback = ThreatAction.allow,
    Map<String, Set<Threat>> features = const <String, Set<Threat>>{},
  }) {
    if (name.trim().isEmpty) {
      throw ArgumentError.value(name, 'name', 'a policy needs a name');
    }
    return ThreatPolicy(
        name: name, actions: actions, fallback: fallback, features: features);
  }

  /// The policy for [environment], with any entries the app wants to change.
  factory ThreatPolicy.forEnvironment(
    GuardEnvironment environment, {
    Map<Threat, ThreatAction> overrides = const <Threat, ThreatAction>{},
    Map<String, Set<Threat>> features = const <String, Set<Threat>>{},
  }) {
    final defaults = ThreatPolicy.defaults[environment]!;
    return ThreatPolicy(
      name: environment.name,
      actions: <Threat, ThreatAction>{...defaults, ...overrides},
      features: features,
    );
  }

  /// Production defaults, with any entries the app wants to change.
  factory ThreatPolicy.production({
    Map<Threat, ThreatAction> overrides = const <Threat, ThreatAction>{},
    Map<String, Set<Threat>> features = const <String, Set<Threat>>{},
  }) =>
      ThreatPolicy.forEnvironment(GuardEnvironment.production,
          overrides: overrides, features: features);

  /// Staging defaults: nothing stops the app, everything is reported.
  factory ThreatPolicy.staging({
    Map<Threat, ThreatAction> overrides = const <Threat, ThreatAction>{},
    Map<String, Set<Threat>> features = const <String, Set<Threat>>{},
  }) =>
      ThreatPolicy.forEnvironment(GuardEnvironment.staging,
          overrides: overrides, features: features);

  /// Test defaults: nothing blocks, because QA runs on emulators, rooted
  /// devices and attached debuggers. The two that mean the build is not the
  /// build are warned about, and screen capture is logged.
  factory ThreatPolicy.test({
    Map<Threat, ThreatAction> overrides = const <Threat, ThreatAction>{},
    Map<String, Set<Threat>> features = const <String, Set<Threat>>{},
  }) =>
      ThreatPolicy.forEnvironment(GuardEnvironment.test,
          overrides: overrides, features: features);

  /// Development defaults: allow everything, so a rooted test device, a
  /// debugger and an emulator are all expected rather than in the way.
  factory ThreatPolicy.development({
    Map<Threat, ThreatAction> overrides = const <Threat, ThreatAction>{},
    Map<String, Set<Threat>> features = const <String, Set<Threat>>{},
  }) =>
      ThreatPolicy.forEnvironment(GuardEnvironment.development,
          overrides: overrides, features: features);

  /// A policy from [toJson]'s output, so a table can live in a config file.
  ///
  /// ```json
  /// {
  ///   "name": "pilot",
  ///   "fallback": "warn",
  ///   "actions": {"root": "block", "vpn": "restrict"},
  ///   "features": {"transfer": ["root", "vpn"]}
  /// }
  /// ```
  ///
  /// `name`, `actions` and `fallback` are required: a table read from config
  /// says what happens to a threat it does not name instead of inheriting it.
  /// A threat id this package does not know becomes a threat of its own, so a
  /// config can name what the app detects; an unknown action name is an error,
  /// because there is nothing sensible to do with it.
  factory ThreatPolicy.fromJson(Map<String, Object?> json) {
    final name = json['name'];
    if (name is! String || name.trim().isEmpty) {
      throw const FormatException('a policy needs a "name"');
    }

    final rawActions = json['actions'];
    if (rawActions is! Map) {
      throw const FormatException('a policy needs an "actions" map');
    }
    final actions = <Threat, ThreatAction>{};
    for (final entry in rawActions.entries) {
      final id = entry.key.toString();
      // An id this package does not know is a threat the app declared, not a
      // typo to reject: the policy can name it and the app can report it.
      final threat = Threat.named(id);
      final action = ThreatAction.byName(entry.value.toString());
      if (action == null) {
        throw FormatException('unknown action "${entry.value}" for "$id"');
      }
      actions[threat] = action;
    }

    final rawFallback = json['fallback'];
    if (rawFallback is! String) {
      throw const FormatException('a policy needs a "fallback" action');
    }
    final fallback = ThreatAction.byName(rawFallback);
    if (fallback == null) {
      throw FormatException('unknown fallback action "$rawFallback"');
    }

    final features = <String, Set<Threat>>{};
    final rawFeatures = json['features'];
    if (rawFeatures != null) {
      if (rawFeatures is! Map) {
        throw const FormatException(
            '"features" must be a map of name to threats');
      }
      for (final entry in rawFeatures.entries) {
        final names = entry.value;
        if (names is! List) {
          throw FormatException(
              'feature "${entry.key}" must be a list of threat ids');
        }
        features[entry.key.toString()] = <Threat>{
          for (final name in names) Threat.named(name.toString()),
        };
      }
    }

    return ThreatPolicy(
        name: name, actions: actions, fallback: fallback, features: features);
  }

  /// Every default, by environment.
  ///
  /// Production stops on root, a hooking framework, a debugger and a tampered
  /// app; restricts on an emulator, a screenshot and screen recording; warns on
  /// a VPN, because most people on a VPN are ordinary people; and only logs
  /// developer options and USB debugging, because plenty of ordinary phones
  /// have them on and a build that reacted hard would be uninstalled.
  ///
  /// Staging never stops the app: it warns on the serious ones and logs the
  /// rest, so a tester sees the signal without losing the session.
  ///
  /// Test never stops the app either, and allows a debugger and an emulator
  /// outright: a QA device is expected to be rooted and attached to a debugger.
  ///
  /// Development allows everything.
  static final Map<GuardEnvironment, Map<Threat, ThreatAction>> defaults =
      <GuardEnvironment, Map<Threat, ThreatAction>>{
    GuardEnvironment.production: <Threat, ThreatAction>{
      Threat.root: ThreatAction.block,
      Threat.hooking: ThreatAction.block,
      Threat.debugger: ThreatAction.block,
      Threat.emulator: ThreatAction.restrict,
      Threat.developer: ThreatAction.log,
      Threat.vpn: ThreatAction.warn,
      Threat.screenshot: ThreatAction.restrict,
      Threat.screenRecording: ThreatAction.restrict,
      Threat.integrity: ThreatAction.block,
    },
    GuardEnvironment.staging: <Threat, ThreatAction>{
      Threat.root: ThreatAction.warn,
      Threat.hooking: ThreatAction.warn,
      Threat.debugger: ThreatAction.warn,
      Threat.emulator: ThreatAction.allow,
      Threat.developer: ThreatAction.log,
      Threat.vpn: ThreatAction.allow,
      Threat.screenshot: ThreatAction.log,
      Threat.screenRecording: ThreatAction.log,
      Threat.integrity: ThreatAction.warn,
    },
    GuardEnvironment.test: <Threat, ThreatAction>{
      Threat.root: ThreatAction.warn,
      Threat.hooking: ThreatAction.warn,
      Threat.debugger: ThreatAction.allow,
      Threat.emulator: ThreatAction.allow,
      Threat.developer: ThreatAction.allow,
      Threat.vpn: ThreatAction.allow,
      Threat.screenshot: ThreatAction.log,
      Threat.screenRecording: ThreatAction.log,
      Threat.integrity: ThreatAction.warn,
    },
    GuardEnvironment.development: <Threat, ThreatAction>{
      Threat.root: ThreatAction.allow,
      Threat.hooking: ThreatAction.allow,
      Threat.debugger: ThreatAction.allow,
      Threat.emulator: ThreatAction.allow,
      Threat.developer: ThreatAction.allow,
      Threat.vpn: ThreatAction.allow,
      Threat.screenshot: ThreatAction.allow,
      Threat.screenRecording: ThreatAction.allow,
      Threat.integrity: ThreatAction.allow,
    },
  };

  /// What the decision and the summary call this policy: an environment name,
  /// or the app's own name for a [ThreatPolicy.custom] table.
  final String name;

  /// The threats this policy names, and what each one does. A threat that is
  /// not here gets [fallback].
  final Map<Threat, ThreatAction> actions;

  /// What a threat this policy does not name does. [ThreatAction.allow] unless
  /// the policy says otherwise.
  final ThreatAction fallback;

  /// Named app features, and the threats that take each one offline.
  ///
  /// A feature is offline while a threat named for it is detected and that
  /// threat's action is [ThreatAction.restrict] or [ThreatAction.block]. The
  /// names are the app's own: `transfer`, `cardDetails`, `kycUpload`.
  final Map<String, Set<Threat>> features;

  /// The built-in environment this policy is for, or null when it is a custom
  /// policy whose name is not one of the four.
  GuardEnvironment? get environment => GuardEnvironment.byName(name);

  /// What this policy does about [threat]: the entry, or [fallback].
  ThreatAction actionFor(Threat threat) => actions[threat] ?? fallback;

  /// Every threat, resolved: the built-in ones, the app's own, and the fallback
  /// for anything the table does not name.
  Map<Threat, ThreatAction> get resolved => <Threat, ThreatAction>{
        for (final threat in <Threat>{
          ...Threat.values,
          ...actions.keys,
          for (final set in features.values) ...set,
        })
          threat: actionFor(threat),
      };

  /// The threats this policy names.
  Set<Threat> get named => actions.keys.toSet();

  /// A copy with [threat] set to [action]. Works the same on a custom policy.
  ThreatPolicy withAction(Threat threat, ThreatAction action) => ThreatPolicy(
        name: name,
        actions: <Threat, ThreatAction>{...actions, threat: action},
        fallback: fallback,
        features: features,
      );

  /// A copy with [feature] taken offline by [when] threats.
  ///
  /// The threats are added to any this feature already had, so a second call
  /// widens the rule instead of replacing it.
  ThreatPolicy restrictFeature(String feature, {required Set<Threat> when}) =>
      ThreatPolicy(
        name: name,
        actions: actions,
        fallback: fallback,
        features: <String, Set<Threat>>{
          ...features,
          feature: <Threat>{...?features[feature], ...when},
        },
      );

  /// The threats named for [feature].
  Set<Threat> threatsFor(String feature) =>
      features[feature] ?? const <Threat>{};

  /// The feature names, sorted.
  List<String> get featureNames => features.keys.toList()..sort();

  Map<String, Object?> toJson() => <String, Object?>{
        'name': name,
        'fallback': fallback.name,
        'actions': <String, String>{
          for (final entry in actions.entries) entry.key.id: entry.value.name
        },
        'features': <String, List<String>>{
          for (final entry in features.entries)
            entry.key: (entry.value.map((threat) => threat.id).toList()
              ..sort()),
        },
      };
}
