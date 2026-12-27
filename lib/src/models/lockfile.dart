import 'dart:convert';

import 'package:yaml/yaml.dart';

/// One resolved dependency, read from a lockfile or build file.
class ResolvedPackage {
  const ResolvedPackage({
    required this.name,
    required this.version,
    required this.ecosystem,
    required this.manager,
    required this.sourceFile,
    this.line,
  });

  final String name;
  final String version;

  /// OSV ecosystem name, or `CocoaPods` which OSV does not cover.
  final String ecosystem;

  /// `pub`, `npm`, `cocoapods` or `gradle`.
  final String manager;

  final String sourceFile;
  final int? line;

  String get key => '$ecosystem|$name|$version';

  Map<String, String> get params => <String, String>{
        'package': name,
        'version': version,
        'ecosystem': ecosystem,
      };

  @override
  String toString() => '$name $version ($ecosystem)';
}

/// Parsers for the lockfiles and build files the scanner understands.
///
/// Every format here is documented in the README with a link to its upstream
/// specification. Parsers never throw on unexpected input: a file that does not
/// match returns an empty list so one odd project cannot break a scan.
class LockfileParser {
  const LockfileParser._();

  /// Packages the Flutter and Dart SDKs provide. They have no pub.dev release
  /// history, so asking about their "staleness" is meaningless and wrong.
  static const Set<String> sdkPackages = <String>{
    'flutter',
    'flutter_test',
    'flutter_driver',
    'sky_engine',
    'flutter_web_plugins',
    'flutter_localizations',
    'integration_test',
  };

  /// A lockfile entry is only a pub.dev package when it is hosted. `sdk`, `path`
  /// and `git` entries have no release history and must never be queried.
  static bool _isHostedPubEntry(Object? source, String name) {
    if (sdkPackages.contains(name)) return false;
    if (source == null) return true;
    final value = source.toString();
    return value == 'hosted';
  }

  static List<ResolvedPackage> pubspecLock(String text, String file) {
    final Object? doc;
    try {
      doc = loadYaml(text);
    } catch (_) {
      return const <ResolvedPackage>[];
    }
    if (doc is! YamlMap) return const <ResolvedPackage>[];
    final packages = doc['packages'];
    if (packages is! YamlMap) return const <ResolvedPackage>[];
    final lines = text.split('\n');
    final out = <ResolvedPackage>[];
    for (final entry in packages.entries) {
      final value = entry.value;
      if (value is! YamlMap) continue;
      final version = value['version']?.toString();
      if (version == null || version.isEmpty) continue;
      var name = entry.key.toString();
      final description = value['description'];
      if (description is YamlMap && description['name'] != null) {
        name = description['name'].toString();
      }
      // sdk, path and git dependencies are not pub.dev packages.
      if (!_isHostedPubEntry(value['source'], name)) continue;
      out.add(ResolvedPackage(
        name: name,
        version: version,
        ecosystem: 'Pub',
        manager: 'pub',
        sourceFile: file,
        line: _lineOf(
            lines, RegExp('^  ${RegExp.escape(entry.key.toString())}:\\s*\$')),
      ));
    }
    return dedupe(out);
  }

  static List<ResolvedPackage> packageLockJson(String text, String file) {
    final Object? decoded;
    try {
      decoded = jsonDecode(text);
    } catch (_) {
      return const <ResolvedPackage>[];
    }
    if (decoded is! Map) return const <ResolvedPackage>[];
    final out = <ResolvedPackage>[];
    final lines = text.split('\n');

    final packages = decoded['packages'];
    if (packages is Map && packages.isNotEmpty) {
      for (final entry in packages.entries) {
        final path = entry.key.toString();
        final value = entry.value;
        if (path.isEmpty || value is! Map) continue;
        final version = value['version'];
        if (version is! String || version.isEmpty) continue;
        // A linked or file dependency is not an npm package with releases.
        if (value['link'] == true) continue;
        if (version.startsWith('file:')) continue;
        final name = value['name'] is String
            ? value['name'] as String
            : _nameFromNodeModulesPath(path);
        if (name == null) continue;
        out.add(ResolvedPackage(
          name: name,
          version: version,
          ecosystem: 'npm',
          manager: 'npm',
          sourceFile: file,
          line: _lineOf(lines, RegExp('"${RegExp.escape(path)}"\\s*:')),
        ));
      }
      return dedupe(out);
    }

    // npm lockfileVersion 1 nests dependencies.
    final dependencies = decoded['dependencies'];
    if (dependencies is Map) {
      _walkNpmV1(dependencies, out, file, lines, 1);
    }
    return dedupe(out);
  }

  static void _walkNpmV1(
    Map<dynamic, dynamic> dependencies,
    List<ResolvedPackage> out,
    String file,
    List<String> lines,
    int depth,
  ) {
    if (depth > 12) return;
    for (final entry in dependencies.entries) {
      final value = entry.value;
      if (value is! Map) continue;
      final version = value['version'];
      if (version is String && version.isNotEmpty) {
        out.add(ResolvedPackage(
          name: entry.key.toString(),
          version: version,
          ecosystem: 'npm',
          manager: 'npm',
          sourceFile: file,
          line: _lineOf(
              lines, RegExp('"${RegExp.escape(entry.key.toString())}"\\s*:')),
        ));
      }
      final nested = value['dependencies'];
      if (nested is Map) _walkNpmV1(nested, out, file, lines, depth + 1);
    }
  }

  static String? _nameFromNodeModulesPath(String path) {
    final marker = path.lastIndexOf('node_modules/');
    if (marker < 0) return null;
    final rest = path.substring(marker + 'node_modules/'.length);
    if (rest.isEmpty) return null;
    final parts = rest.split('/');
    if (parts.first.startsWith('@') && parts.length >= 2) {
      return '${parts[0]}/${parts[1]}';
    }
    return parts.first;
  }

  /// CocoaPods is not an OSV ecosystem (verified against the OSV ecosystem
  /// list), so these packages are reported as unverified instead of clean.
  static List<ResolvedPackage> podfileLock(String text, String file) {
    final lines = text.split('\n');
    final out = <ResolvedPackage>[];
    var inPods = false;
    for (var index = 0; index < lines.length; index++) {
      final line = lines[index];
      if (line.startsWith('PODS:')) {
        inPods = true;
        continue;
      }
      if (!inPods) continue;
      if (line.trim().isEmpty) continue;
      if (!line.startsWith(' ')) break;
      final match =
          RegExp(r'^  - "?([A-Za-z0-9_+\-./]+) \(([^)]+)\)"?\s*:?\s*$')
              .firstMatch(line);
      if (match == null) continue;
      var name = match.group(1)!;
      if (name.contains('/')) name = name.split('/').first;
      out.add(ResolvedPackage(
        name: name,
        version: match.group(2)!,
        ecosystem: 'CocoaPods',
        manager: 'cocoapods',
        sourceFile: file,
        line: index + 1,
      ));
    }
    return dedupe(out);
  }

  /// Yarn lockfiles, both classic (v1) and berry (v2+) shapes.
  static List<ResolvedPackage> yarnLock(String text, String file) {
    final out = <ResolvedPackage>[];
    final lines = text.split('\n');
    String? header;
    var headerLine = 0;
    for (var index = 0; index < lines.length; index++) {
      final line = lines[index];
      if (line.trim().isEmpty || line.trimLeft().startsWith('#')) continue;
      if (!line.startsWith(' ') && line.trimRight().endsWith(':')) {
        header = line.trimRight();
        header = header.substring(0, header.length - 1);
        headerLine = index + 1;
        // Berry writes a __metadata block with its own version key.
        if (header.startsWith('__')) header = null;
        continue;
      }
      if (header == null) continue;
      final match =
          RegExp(r'^\s+version:?\s+"?([^"\s]+)"?\s*$').firstMatch(line);
      if (match == null) continue;
      for (final spec in header.split(',')) {
        final name = _yarnName(spec.trim());
        if (name == null) continue;
        out.add(ResolvedPackage(
          name: name,
          version: match.group(1)!,
          ecosystem: 'npm',
          manager: 'yarn',
          sourceFile: file,
          line: headerLine,
        ));
      }
      header = null;
    }
    return dedupe(out);
  }

  /// `"@babel/core@npm:^7.0.0"` becomes `@babel/core`, `lodash@^4` becomes
  /// `lodash`.
  static String? _yarnName(String spec) {
    var value = spec.trim();
    if (value.startsWith('"') && value.endsWith('"') && value.length > 1) {
      value = value.substring(1, value.length - 1);
    }
    if (value.isEmpty) return null;
    final separator = value.lastIndexOf('@');
    if (separator <= 0) return value;
    return value.substring(0, separator);
  }

  static int? _lineOf(List<String> lines, RegExp pattern) {
    for (var index = 0; index < lines.length; index++) {
      if (pattern.hasMatch(lines[index])) return index + 1;
    }
    return null;
  }

  /// Keeps one entry per name, version and ecosystem, preferring the first.
  static List<ResolvedPackage> dedupe(List<ResolvedPackage> packages) {
    final seen = <String>{};
    final out = <ResolvedPackage>[];
    for (final package in packages) {
      if (seen.add(package.key)) out.add(package);
    }
    return out;
  }
}
