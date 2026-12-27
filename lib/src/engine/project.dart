import 'dart:convert';

/// Project kinds supported in v0.1.
///
/// Only Flutter and React Native are supported on purpose: those are the two
/// stacks where the file level checks in this package have been exercised.
enum ProjectType {
  flutter('flutter'),
  reactNative('react-native'),
  unknown('unknown');

  const ProjectType(this.cliName);

  /// Value accepted by `--type` and written in reports.
  final String cliName;

  String get labelKey => 'project.type.$name';

  /// True where the scanner reads Dart source in depth.
  bool get hasDartSource => this == ProjectType.flutter;

  /// True where the scanner reads JS and TS source.
  bool get hasJavaScriptSource => this == ProjectType.reactNative;

  static ProjectType? tryParse(String? value) {
    if (value == null) return null;
    final normalized = value.trim().toLowerCase().replaceAll('_', '-');
    for (final type in ProjectType.values) {
      if (type.cliName == normalized) return type;
    }
    return switch (normalized) {
      'rn' => ProjectType.reactNative,
      _ => null,
    };
  }
}

/// Detected project type, plus the evidence used to decide it.
class ProjectInfo {
  const ProjectInfo(
      {required this.type, required this.name, required this.evidence});

  final ProjectType type;
  final String name;

  /// Short human readable reason, shown in the scan output so detection is not
  /// a black box.
  final String evidence;

  static ProjectInfo detect(Map<String, String> filesByPath,
      {String fallbackName = 'project'}) {
    final pubspec = filesByPath['pubspec.yaml'];
    if (pubspec != null) {
      final hasFlutterSection =
          RegExp(r'^flutter\s*:', multiLine: true).hasMatch(pubspec) ||
              pubspec.contains('sdk: flutter') ||
              filesByPath.containsKey('lib/main.dart');
      if (hasFlutterSection) {
        return ProjectInfo(
          type: ProjectType.flutter,
          name: _pubspecName(pubspec) ?? fallbackName,
          evidence: 'pubspec.yaml with a Flutter dependency',
        );
      }
    }

    final packageJson = filesByPath['package.json'];
    if (packageJson != null) {
      try {
        final decoded = jsonDecode(packageJson);
        if (decoded is Map) {
          final deps = <String>{};
          for (final key in <String>['dependencies', 'devDependencies']) {
            final value = decoded[key];
            if (value is Map) {
              deps.addAll(value.keys.map((name) => name.toString()));
            }
          }
          if (deps.contains('react-native') || deps.contains('expo')) {
            return ProjectInfo(
              type: ProjectType.reactNative,
              name: decoded['name']?.toString() ?? fallbackName,
              evidence: 'package.json depends on react-native',
            );
          }
        }
      } on FormatException {
        // A broken package.json is not a project type signal.
      }
    }

    return ProjectInfo(
      type: ProjectType.unknown,
      name: fallbackName,
      evidence:
          'no pubspec.yaml with Flutter and no package.json with react-native',
    );
  }

  static String? _pubspecName(String pubspec) {
    final match = RegExp(r'^name:\s*([A-Za-z0-9_]+)', multiLine: true)
        .firstMatch(pubspec);
    return match?.group(1);
  }
}
