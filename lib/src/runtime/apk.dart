import 'dart:io';

import 'package:path/path.dart' as p;

/// Where the APK came from, so the report can say it.
class ApkInfo {
  const ApkInfo({required this.path, required this.source});

  final String path;

  /// `--apk`, `flutter-apk`, `gradle-output` or `missing`.
  final String source;

  bool get exists => path.isNotEmpty && File(path).existsSync();
}

/// The package name and launch activity, and where they were read from.
class PackageInfo {
  const PackageInfo(
      {required this.package, this.activity, required this.source});

  final String package;
  final String? activity;

  /// `aapt`, `apkanalyzer`, `project-manifest` or `unknown`.
  final String source;

  bool get isKnown => package.isNotEmpty && package != 'unknown';

  String get launchComponent =>
      activity == null ? package : '$package/$activity';
}

/// Finds the APK and works out what to launch.
class ApkResolver {
  const ApkResolver._();

  static const List<String> _globs = <String>[
    'build/app/outputs/flutter-apk',
    'build/app/outputs/apk/release',
    'android/app/build/outputs/apk/release',
    'android/app/build/outputs/apk/debug',
  ];

  /// An explicit `--apk` wins. Otherwise the newest APK in the usual build
  /// output folders.
  static ApkInfo discover(String projectRoot, {String? explicitPath}) {
    if (explicitPath != null && explicitPath.isNotEmpty) {
      return ApkInfo(
          path: p.normalize(p.absolute(explicitPath)), source: '--apk');
    }
    final candidates = <File>[];
    for (final relative in _globs) {
      final directory = Directory(p.join(projectRoot, relative));
      if (!directory.existsSync()) continue;
      for (final entity in directory.listSync(recursive: true)) {
        if (entity is File && entity.path.endsWith('.apk')) {
          candidates.add(entity);
        }
      }
    }
    if (candidates.isEmpty) return const ApkInfo(path: '', source: 'missing');
    candidates
        .sort((a, b) => b.statSync().modified.compareTo(a.statSync().modified));
    return ApkInfo(
        path: p.normalize(candidates.first.absolute.path),
        source: 'build-output');
  }

  /// Reads the package name and launch activity from the APK when a tool can,
  /// and from the project manifest when none can.
  static Future<PackageInfo> resolve(
    String projectRoot,
    String? apkPath,
    Future<String?> Function(String tool, List<String> args) runTool,
  ) async {
    if (apkPath != null && apkPath.isNotEmpty) {
      final badging =
          await runTool('aapt', <String>['dump', 'badging', apkPath]);
      final parsed = parseBadging(badging);
      if (parsed != null) return parsed;

      final applicationId = await runTool(
          'apkanalyzer', <String>['manifest', 'application-id', apkPath]);
      if (applicationId != null && applicationId.trim().isNotEmpty) {
        final activity = await runTool(
            'apkanalyzer', <String>['manifest', 'print', apkPath]);
        return PackageInfo(
          package: applicationId.trim(),
          activity: parseLaunchActivity(activity ?? ''),
          source: 'apkanalyzer',
        );
      }
    }
    return fromProject(projectRoot);
  }

  /// `package: name='com.example.app' ... launchable-activity: name='.MainActivity'`
  static PackageInfo? parseBadging(String? output) {
    if (output == null) return null;
    final package =
        RegExp(r"package: name='([^']+)'").firstMatch(output)?.group(1);
    if (package == null) return null;
    final activity = RegExp(r"launchable-activity: name='([^']+)'")
        .firstMatch(output)
        ?.group(1);
    return PackageInfo(package: package, activity: activity, source: 'aapt');
  }

  static String? parseLaunchActivity(String manifestPrint) {
    final match = RegExp(r'android:name="([^"]*MainActivity[^"]*)"')
        .firstMatch(manifestPrint);
    if (match != null) return match.group(1);
    return null;
  }

  /// The project fallback: the manifest package attribute, or the Gradle
  /// `applicationId` (or `namespace`). No Android tooling needed.
  static PackageInfo fromProject(String projectRoot) {
    final manifest =
        File(p.join(projectRoot, 'android/app/src/main/AndroidManifest.xml'));
    String? package;
    String? activity;
    if (manifest.existsSync()) {
      final text = manifest.readAsStringSync();
      package = RegExp(r'package="([^"]+)"').firstMatch(text)?.group(1);
      activity =
          RegExp(r'<activity[^>]*android:name="([^"]+)"', multiLine: true)
              .firstMatch(text)
              ?.group(1);
    }
    if (package == null) {
      final gradle = File(p.join(projectRoot, 'android/app/build.gradle'));
      if (gradle.existsSync()) {
        final text = gradle.readAsStringSync();
        package = RegExp('applicationId\\s*=?\\s*["\']([^"\']+)["\']')
                .firstMatch(text)
                ?.group(1) ??
            RegExp('namespace\\s*=?\\s*["\']([^"\']+)["\']')
                .firstMatch(text)
                ?.group(1);
      }
    }
    if (package == null) {
      return const PackageInfo(package: 'unknown', source: 'unknown');
    }
    return PackageInfo(
        package: package, activity: activity, source: 'project-manifest');
  }
}
