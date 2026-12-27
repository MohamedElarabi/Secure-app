import 'dart:io';

import 'package:path/path.dart' as p;
import 'package:yaml/yaml.dart';

import '../models/data_class.dart';
import '../models/severity.dart';
import '../util/glob.dart';

/// Thrown when `secure_app.yaml` cannot be understood.
class ConfigException implements Exception {
  ConfigException(this.message, {this.sourcePath});

  final String message;
  final String? sourcePath;

  @override
  String toString() => sourcePath == null ? message : '$sourcePath: $message';
}

/// A suppression for one rule, optionally limited to a path and a date.
class MuteRule {
  const MuteRule({required this.rule, this.path, this.until, this.reason});

  /// Rule id, e.g. `SA-ANDROID-ALLOW_BACKUP`.
  final String rule;

  /// Optional glob on the project relative path.
  final String? path;

  /// Inclusive last day the mute applies. Null means until removed.
  final DateTime? until;

  final String? reason;

  bool matches(String ruleId, String? file) {
    if (ruleId != rule) return false;
    final pattern = path;
    if (pattern == null) return true;
    if (file == null) return false;
    return Glob.matches(pattern, file);
  }

  /// True on the day after [until].
  bool isExpired(DateTime now) {
    final limit = until;
    if (limit == null) return false;
    final endOfDay = DateTime(limit.year, limit.month, limit.day)
        .add(const Duration(days: 1));
    return !now.isBefore(endOfDay);
  }

  Map<String, Object?> toJson() => <String, Object?>{
        'rule': rule,
        if (path != null) 'path': path,
        if (until != null) 'until': _formatDate(until!),
        if (reason != null) 'reason': reason,
      };

  static String _formatDate(DateTime date) =>
      '${date.year.toString().padLeft(4, '0')}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')}';
}

/// The scanner configuration, read from `secure_app.yaml`.
class Config {
  const Config({
    this.version = 1,
    this.failOn = Severity.high,
    this.disabledChecks = const <String>[],
    this.mutes = const <MuteRule>[],
    this.ignorePaths = const <String>[],
    this.allowlist = const <String>[],
    this.offline = false,
    this.reportDir = 'secure_app_report',
    this.staleAfterMonths = 24,
    this.extraDataClasses = const <DataClassSpec>[],
    this.disabledDataClasses = const <String>[],
    this.pins = const <String, List<String>>{},
  });

  static const String fileName = 'secure_app.yaml';

  final int version;

  /// Severity that makes the CLI exit non-zero. Null disables CI failure.
  final Severity? failOn;

  final List<String> disabledChecks;
  final List<MuteRule> mutes;
  final List<String> ignorePaths;

  /// Exact strings never reported as secrets.
  final List<String> allowlist;

  final bool offline;
  final String reportDir;

  /// A dependency with no release for this many months is reported as stale.
  final int staleAfterMonths;

  final List<DataClassSpec> extraDataClasses;
  final List<String> disabledDataClasses;

  /// Pins supplied by the user, `host` to the pin values to compare, for code
  /// whose pin value only exists at runtime.
  final Map<String, List<String>> pins;

  Config copyWith({
    int? version,
    Severity? failOn,
    bool clearFailOn = false,
    List<String>? disabledChecks,
    List<MuteRule>? mutes,
    List<String>? ignorePaths,
    List<String>? allowlist,
    bool? offline,
    String? reportDir,
    int? staleAfterMonths,
    List<DataClassSpec>? extraDataClasses,
    List<String>? disabledDataClasses,
    Map<String, List<String>>? pins,
  }) =>
      Config(
        version: version ?? this.version,
        failOn: clearFailOn ? null : (failOn ?? this.failOn),
        disabledChecks: disabledChecks ?? this.disabledChecks,
        mutes: mutes ?? this.mutes,
        ignorePaths: ignorePaths ?? this.ignorePaths,
        allowlist: allowlist ?? this.allowlist,
        offline: offline ?? this.offline,
        reportDir: reportDir ?? this.reportDir,
        staleAfterMonths: staleAfterMonths ?? this.staleAfterMonths,
        extraDataClasses: extraDataClasses ?? this.extraDataClasses,
        disabledDataClasses: disabledDataClasses ?? this.disabledDataClasses,
        pins: pins ?? this.pins,
      );

  factory Config.defaults() => const Config();

  /// Data classes to use: built ins minus disabled, plus team defined ones.
  List<DataClassSpec> get dataClasses {
    final byId = <String, DataClassSpec>{};
    for (final spec in defaultDataClasses) {
      if (disabledDataClasses.contains(spec.id)) continue;
      byId[spec.id] = spec;
    }
    for (final spec in extraDataClasses) {
      byId[spec.id] = spec;
    }
    return byId.values.toList(growable: false);
  }

  /// The first mute that applies to [ruleId] and [file], if any.
  MuteRule? muteFor(String ruleId, String? file) {
    for (final rule in mutes) {
      if (rule.matches(ruleId, file)) return rule;
    }
    return null;
  }

  bool isCheckDisabled(String checkId) => disabledChecks.contains(checkId);

  bool isPathIgnored(String path) => Glob.matchesAny(ignorePaths, path);

  bool isAllowlisted(String value) => allowlist.contains(value);

  /// Reads `secure_app.yaml` from [rootPath] when it exists.
  static Config loadFromDirectory(String rootPath) {
    final file = File(p.join(rootPath, fileName));
    if (!file.existsSync()) return Config.defaults();
    return Config.parse(file.readAsStringSync(), sourcePath: file.path);
  }

  factory Config.parse(String source, {String sourcePath = fileName}) {
    final Object? document;
    try {
      document = loadYaml(source);
    } on YamlException catch (error) {
      throw ConfigException('invalid YAML: ${error.message}',
          sourcePath: sourcePath);
    }
    if (document == null) return Config.defaults();
    if (document is! YamlMap) {
      throw ConfigException('the config file must be a YAML map',
          sourcePath: sourcePath);
    }

    final version = document['version'] ?? 1;
    if (version is! int || version != 1) {
      throw ConfigException('unsupported config version: $version (expected 1)',
          sourcePath: sourcePath);
    }

    Severity? failOn = Severity.high;
    final rawFailOn = document['fail_on'];
    if (rawFailOn != null) {
      final text = rawFailOn.toString().trim().toLowerCase();
      if (text == 'none') {
        failOn = null;
      } else {
        failOn = Severity.tryParse(text);
        if (failOn == null) {
          throw ConfigException(
            'fail_on must be one of critical, high, medium, low, info or none (got "$rawFailOn")',
            sourcePath: sourcePath,
          );
        }
      }
    }

    final mutes = <MuteRule>[];
    final rawMute = document['mute'];
    if (rawMute != null) {
      if (rawMute is! YamlList) {
        throw ConfigException('mute must be a list', sourcePath: sourcePath);
      }
      for (final entry in rawMute) {
        if (entry is! YamlMap) {
          throw ConfigException('each mute entry must be a map with a rule key',
              sourcePath: sourcePath);
        }
        final rule = entry['rule']?.toString();
        if (rule == null || rule.isEmpty) {
          throw ConfigException('each mute entry needs a rule id',
              sourcePath: sourcePath);
        }
        DateTime? until;
        final rawUntil = entry['until'];
        if (rawUntil != null) {
          until = _parseDate(rawUntil.toString());
          if (until == null) {
            throw ConfigException(
                'mute until must be a date like 2026-06-30 (got "$rawUntil")',
                sourcePath: sourcePath);
          }
        }
        mutes.add(MuteRule(
          rule: rule,
          path: entry['path']?.toString(),
          until: until,
          reason: entry['reason']?.toString(),
        ));
      }
    }

    final extraDataClasses = <DataClassSpec>[];
    final disabledDataClasses = <String>[];
    final rawDataClasses = document['data_classes'];
    if (rawDataClasses != null) {
      if (rawDataClasses is! YamlMap) {
        throw ConfigException(
            'data_classes must be a map with add and disable lists',
            sourcePath: sourcePath);
      }
      final add = rawDataClasses['add'];
      if (add != null) {
        if (add is! YamlList) {
          throw ConfigException('data_classes.add must be a list',
              sourcePath: sourcePath);
        }
        for (final entry in add) {
          if (entry is! YamlMap) {
            throw ConfigException('each data_classes.add entry must be a map',
                sourcePath: sourcePath);
          }
          final id = entry['id']?.toString();
          final names = _stringList(entry['names']);
          if (id == null || id.isEmpty || names.isEmpty) {
            throw ConfigException(
                'each data_classes.add entry needs an id and a names list',
                sourcePath: sourcePath);
          }
          final pattern = entry['regex']?.toString();
          if (pattern != null) {
            try {
              RegExp(pattern);
            } on FormatException catch (error) {
              throw ConfigException(
                  'data class "$id" has an invalid regex: ${error.message}',
                  sourcePath: sourcePath);
            }
          }
          extraDataClasses.add(DataClassSpec(
            id: id,
            category: entry['category']?.toString() ?? 'custom',
            names: names,
            pattern: pattern,
            valuePattern: entry['value_regex']?.toString(),
          ));
        }
      }
      disabledDataClasses.addAll(_stringList(rawDataClasses['disable']));
    }

    final offline = document['offline'];
    if (offline != null && offline is! bool) {
      throw ConfigException('offline must be true or false',
          sourcePath: sourcePath);
    }

    var staleAfterMonths = 24;
    final rawStale = document['stale_after_months'];
    if (rawStale != null) {
      final parsed = int.tryParse(rawStale.toString());
      if (parsed == null || parsed < 1) {
        throw ConfigException(
            'stale_after_months must be a positive number of months',
            sourcePath: sourcePath);
      }
      staleAfterMonths = parsed;
    }

    final report = document['report'];
    String reportDir = 'secure_app_report';
    if (report is YamlMap && report['dir'] != null) {
      reportDir = report['dir'].toString();
    }

    return Config(
      version: version,
      failOn: failOn,
      disabledChecks: _stringList(document['disabled_checks']),
      mutes: mutes,
      ignorePaths: _stringList(document['ignore_paths']),
      allowlist: _stringList(document['allowlist']),
      offline: offline == true,
      reportDir: reportDir,
      staleAfterMonths: staleAfterMonths,
      extraDataClasses: extraDataClasses,
      disabledDataClasses: disabledDataClasses,
      pins: _pins(document['pins'], sourcePath: sourcePath),
    );
  }

  /// `pins:` accepts either a list of `host=PIN[,PIN]` strings or a map of
  /// host to a list of pins.
  static Map<String, List<String>> _pins(Object? raw, {String? sourcePath}) {
    final pins = <String, List<String>>{};
    if (raw == null) return pins;
    if (raw is YamlMap) {
      raw.forEach((key, value) {
        final host = key.toString().trim();
        if (host.isEmpty) return;
        if (value is YamlList || value is List) {
          pins[host] = (value as List)
              .map((item) => item.toString().trim())
              .where((item) => item.isNotEmpty)
              .toList();
        } else {
          pins[host] = value
              .toString()
              .split(',')
              .map((item) => item.trim())
              .where((item) => item.isNotEmpty)
              .toList();
        }
      });
      return pins;
    }
    if (raw is YamlList || raw is List) {
      for (final item in raw as List) {
        final parsed = parsePinArgument(item.toString());
        if (parsed == null) {
          throw ConfigException('pins entries look like host=PIN[,PIN]',
              sourcePath: sourcePath);
        }
        pins.putIfAbsent(parsed.$1, () => <String>[]).addAll(parsed.$2);
      }
      return pins;
    }
    throw ConfigException('pins must be a list or a map',
        sourcePath: sourcePath);
  }

  /// Parses `host=PIN[,PIN]`, the shape `--pin` takes.
  static (String, List<String>)? parsePinArgument(String value) {
    final index = value.indexOf('=');
    if (index <= 0) return null;
    final host = value.substring(0, index).trim();
    final pins = value
        .substring(index + 1)
        .split(',')
        .map((item) => item.trim())
        .where((item) => item.isNotEmpty)
        .toList();
    if (host.isEmpty || pins.isEmpty) return null;
    return (host, pins);
  }

  /// The commented file `secure_app init` writes.
  static String toYaml() => '''# secure_app configuration
# Docs: https://pub.dev/packages/secure_app
version: 1

# Lowest severity that makes `secure_app scan` exit with code 1.
# One of critical, high, medium, low, info, or none to never fail the build.
fail_on: high

# Checks to turn off completely, by check id (see `secure_app checks`).
disabled_checks: []
#  - SA-BUILD

# Silence one rule until a date. The rule starts reporting again the day after
# `until`, and the report tells you the mute expired.
mute: []
#  - rule: SA-ANDROID-ALLOW_BACKUP
#    path: android/app/src/main/AndroidManifest.xml
#    until: 2026-06-30
#    reason: "JIRA-412, backup stays on until the migration"

# How long a dependency can go without a release before it is reported as
# unmaintained. 24 months is the default.
stale_after_months: 24

# Paths skipped by every check. Globs: * within a segment, ** across segments.
ignore_paths:
  - test/**
  - example/**
  - "**/*.g.dart"

# Exact strings that must never be reported as secrets (dummy keys, test data).
allowlist: []

# true skips every network lookup (OSV.dev, pub.dev, npm). Same as --offline.
offline: false

report:
  dir: secure_app_report

# Add your own sensitive field names. Matching is on the identifier, so
# `customer_ref`, `customerRef` and `customer-ref` all hit.
data_classes:
  add: []
#    - id: customer_ref
#      category: identity
#      names: [customer_ref, customerRef, cust_ref]
#      regex: 'CUST-[0-9]{8}'
  disable: []
#    - amount
''';

  static List<String> _stringList(Object? value) {
    if (value == null) return const <String>[];
    if (value is YamlList) {
      return value.map((item) => item.toString()).toList(growable: false);
    }
    if (value is String) return <String>[value];
    return const <String>[];
  }

  static DateTime? _parseDate(String value) {
    final match = RegExp(r'^(\d{4})-(\d{2})-(\d{2})$').firstMatch(value.trim());
    if (match == null) return null;
    final year = int.tryParse(match.group(1)!);
    final month = int.tryParse(match.group(2)!);
    final day = int.tryParse(match.group(3)!);
    if (year == null || month == null || day == null) return null;
    final parsed = DateTime(year, month, day);
    if (parsed.month != month || parsed.day != day) return null;
    return parsed;
  }
}
