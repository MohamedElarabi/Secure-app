import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import '../config/config.dart';
import '../models/protection_status.dart';
import '../models/scan_result.dart';
import '../models/severity.dart';
import '../net/osv_client.dart';
import '../net/release_client.dart';
import '../util/glob.dart';
import 'project.dart';

/// One file in the scanned project.
class SourceFile {
  SourceFile({required this.relativePath, required this.absolutePath});

  final String relativePath;
  final String absolutePath;

  String? _text;
  List<String>? _lines;
  bool? _isText;

  String get basename => p.basename(relativePath);

  String get extension {
    final name = basename;
    final dot = name.lastIndexOf('.');
    return dot <= 0 ? '' : name.substring(dot + 1).toLowerCase();
  }

  /// File contents, decoded leniently. Binary files read as empty text.
  String get text => _text ??= _read();

  List<String> get lines => _lines ??= const LineSplitter().convert(text);

  bool get isText => _isText ??= _looksText();

  String _read() {
    try {
      final bytes = File(absolutePath).readAsBytesSync();
      if (bytes.length > 4 * 1024 * 1024) return '';
      return utf8.decode(bytes, allowMalformed: true).replaceAll('\r\n', '\n');
    } on FileSystemException {
      return '';
    }
  }

  bool _looksText() {
    try {
      final raf = File(absolutePath).openSync();
      try {
        final probe = raf.readSync(4096);
        for (final byte in probe) {
          if (byte == 0) return false;
        }
      } finally {
        raf.closeSync();
      }
      return true;
    } on FileSystemException {
      return false;
    }
  }
}

/// Everything a check needs: the files, the config, the project type and the
/// optional network clients.
class ScanContext {
  ScanContext({
    required this.rootPath,
    required this.config,
    required this.files,
    required this.project,
    this.osv,
    this.releases,
    DateTime? now,
  }) : now = now ?? DateTime.now();

  final String rootPath;
  final Config config;
  final List<SourceFile> files;
  final ProjectInfo project;

  /// Null in offline mode, or when the caller did not wire a client.
  final OsvClient? osv;

  /// Null in offline mode, or when the caller did not wire a client.
  final ReleaseClient? releases;

  final DateTime now;

  bool get offline => config.offline || osv == null;

  /// Skips reported by checks themselves (offline mode, missing lockfile).
  final List<SkippedCheck> skipped = <SkippedCheck>[];

  /// Per area conclusions from checks that can report a positive as well as a
  /// negative, so silence is never ambiguous.
  final List<ProtectionStatus> protectionStatus = <ProtectionStatus>[];

  void protection(ProtectionStatus status) => protectionStatus.add(status);

  void skip(String checkId, String reasonKey,
      {Map<String, String> params = const <String, String>{}}) {
    skipped.add(
        SkippedCheck(checkId: checkId, reasonKey: reasonKey, params: params));
  }

  List<SourceFile> get textFiles => files.where((file) => file.isText).toList();

  List<SourceFile> withExtension(Iterable<String> extensions) {
    final wanted = extensions.map((value) => value.toLowerCase()).toSet();
    return files.where((file) => wanted.contains(file.extension)).toList();
  }

  List<SourceFile> basenameIs(String name) =>
      files.where((file) => file.basename == name).toList();

  List<SourceFile> basenameMatches(RegExp pattern) =>
      files.where((file) => pattern.hasMatch(file.basename)).toList();

  SourceFile? byPath(String relativePath) {
    final normalized = relativePath.replaceAll('\\', '/');
    for (final file in files) {
      if (file.relativePath == normalized) return file;
    }
    return null;
  }

  /// Findings for a file path that may not exist in the walk (for example a
  /// manifest referenced from another manifest).
  String? readPath(String relativePath) => byPath(relativePath)?.text;

  static ScanContext create(
    String rootPath, {
    required Config config,
    ProjectType? forcedType,
    OsvClient? osv,
    ReleaseClient? releases,
    DateTime? now,
    List<SourceFile>? files,
  }) {
    final walked =
        files ?? FileWalker.walk(rootPath, ignoreGlobs: config.ignorePaths);
    final byPath = <String, String>{};
    for (final file in walked) {
      // Only the first 64 KB are needed for project detection.
      final text = file.text;
      byPath[file.relativePath] =
          text.length > 65536 ? text.substring(0, 65536) : text;
    }
    final detected = ProjectInfo.detect(byPath,
        fallbackName: p.basename(p.normalize(p.absolute(rootPath))));
    final project = forcedType == null
        ? detected
        : ProjectInfo(
            type: forcedType,
            name: detected.name,
            evidence: 'forced with --type ${forcedType.cliName}',
          );
    return ScanContext(
      rootPath: rootPath,
      config: config,
      files: walked,
      project: project,
      osv: osv,
      releases: releases,
      now: now,
    );
  }

  /// Convenience for tests and checks that need a severity threshold.
  Severity? get failOn => config.failOn;
}

/// Walks a project directory, skipping build output, VCS data and binaries.
class FileWalker {
  const FileWalker._();

  /// Generated output is never source, and scanning it produces findings the
  /// team has to triage by hand. These are skipped with no configuration: a
  /// build directory is not something a user should have to remember.
  static const Set<String> skippedDirectories = <String>{
    '.git',
    '.dart_tool',
    '.gradle',
    '.idea',
    '.vscode',
    '.symlinks',
    '.pub-cache',
    '.cxx',
    '.kotlin',
    'CMakeFiles',
    'build',
    'coverage',
    'node_modules',
    'Pods',
    'DerivedData',
    '.next',
    'vendor',
    'ephemeral',
    '.plugin_symlinks',
    '.fvm',
    '.flutter-plugins-dependencies',
  };

  /// Path segments that only ever appear in generated configuration.
  static const Set<String> generatedSegments = <String>{
    'RelWithDebInfo',
    'CMakeFiles',
    'Debug',
    'Release',
    'Profile',
  };

  static const Set<String> binaryExtensions = <String>{
    'png',
    'jpg',
    'jpeg',
    'gif',
    'webp',
    'bmp',
    'ico',
    'tif',
    'tiff',
    'heic',
    'mp3',
    'mp4',
    'mov',
    'wav',
    'aac',
    'ogg',
    'webm',
    'm4a',
    'ttf',
    'otf',
    'woff',
    'woff2',
    'eot',
    'jar',
    'aar',
    'so',
    'dylib',
    'a',
    'o',
    'class',
    'dex',
    'zip',
    'gz',
    'tar',
    '7z',
    'rar',
    'apk',
    'aab',
    'ipa',
    'xcarchive',
    'pdf',
    'sqlite',
    'db',
    'realm',
    'keystore',
    'jks',
    'p12',
    'mobileprovision',
    'pyc',
    'wasm',
    'bin',
  };

  static const Set<String> _buildRoots = <String>{
    '.cxx',
    'build',
    'Pods',
    'DerivedData'
  };

  static List<SourceFile> walk(String rootPath,
      {List<String> ignoreGlobs = const <String>[],
      int maxFileBytes = 4 * 1024 * 1024}) {
    final root = Directory(rootPath);
    if (!root.existsSync()) return const <SourceFile>[];
    final absoluteRoot = p.normalize(root.absolute.path);
    final out = <SourceFile>[];
    try {
      for (final entity in root.listSync(recursive: true, followLinks: false)) {
        if (entity is! File) continue;
        final absolute = p.normalize(entity.absolute.path);
        final relative =
            p.relative(absolute, from: absoluteRoot).replaceAll('\\', '/');
        if (relative.startsWith('../')) continue;
        final segments = relative.split('/');
        if (segments.any(skippedDirectories.contains)) continue;
        // `Debug` and `RelWithDebInfo` are build configuration folders; they
        // are only generated output when they sit under a build tree.
        if (segments.any(generatedSegments.contains) &&
            segments.any(_buildRoots.contains)) {
          continue;
        }
        if (relative.endsWith('.iml')) continue;
        final name = segments.last;
        final dot = name.lastIndexOf('.');
        final extension = dot <= 0 ? '' : name.substring(dot + 1).toLowerCase();
        if (binaryExtensions.contains(extension)) continue;
        if (ignoreGlobs.isNotEmpty && Glob.matchesAny(ignoreGlobs, relative)) {
          continue;
        }
        try {
          if (entity.lengthSync() > maxFileBytes) continue;
        } on FileSystemException {
          continue;
        }
        out.add(SourceFile(relativePath: relative, absolutePath: absolute));
      }
    } on FileSystemException {
      // An unreadable directory means fewer files, never a crash.
    }
    out.sort((a, b) => a.relativePath.compareTo(b.relativePath));
    return out;
  }
}
