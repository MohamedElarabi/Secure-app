import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

import 'process_runner.dart';

/// Where a downloaded frida-server ended up, or why there is none.
class FridaFetchResult {
  const FridaFetchResult(
      {this.path, this.reason, this.evidence = const <String>[]});

  final String? path;
  final String? reason;
  final List<String> evidence;

  bool get ok => path != null;
}

/// Fetches a URL and returns its bytes. Injectable so tests never touch the
/// network.
abstract class FridaFetcher {
  Future<FridaAsset> get(Uri uri);
}

class FridaAsset {
  const FridaAsset({this.bytes, this.statusCode = 0, this.error});

  final List<int>? bytes;
  final int statusCode;
  final String? error;

  bool get ok =>
      error == null && bytes != null && statusCode >= 200 && statusCode < 300;
}

/// The real network client: one GET, a timeout, and a size cap.
class HttpFridaFetcher implements FridaFetcher {
  HttpFridaFetcher({this.timeout = const Duration(seconds: 60)});

  final Duration timeout;

  static const int maxBytes = 80 * 1024 * 1024;

  @override
  Future<FridaAsset> get(Uri uri) async {
    final client = HttpClient()
      ..connectionTimeout = const Duration(seconds: 20);
    try {
      final request = await client.getUrl(uri).timeout(timeout);
      request.headers.set(HttpHeaders.userAgentHeader, 'secure_app');
      final response = await request.close().timeout(timeout);
      if (response.statusCode < 200 || response.statusCode >= 300) {
        await response.drain<void>();
        return FridaAsset(
            statusCode: response.statusCode,
            error: 'HTTP ${response.statusCode}');
      }
      final builder = BytesBuilder(copy: false);
      await for (final chunk in response.timeout(timeout)) {
        builder.add(chunk);
        if (builder.length > maxBytes) {
          return FridaAsset(
              statusCode: response.statusCode,
              error:
                  'the download is larger than ${maxBytes ~/ (1024 * 1024)} MB');
        }
      }
      return FridaAsset(
          bytes: builder.takeBytes(), statusCode: response.statusCode);
    } on TimeoutException {
      return const FridaAsset(error: 'the download timed out');
    } on SocketException catch (error) {
      return FridaAsset(error: 'cannot reach github.com: ${error.message}');
    } on HttpException catch (error) {
      return FridaAsset(error: 'the download failed: ${error.message}');
    } finally {
      client.close(force: true);
    }
  }
}

/// Downloads frida-server for one device ABI, caches it, and reuses the cache.
///
/// Only ever called when the caller passed `--download`. Nothing here runs on a
/// normal `--frida` run.
class FridaDownloader {
  FridaDownloader({
    required this.runner,
    FridaFetcher? fetcher,
    String? cacheDir,
  })  : fetcher = fetcher ?? HttpFridaFetcher(),
        cacheDir = cacheDir ?? defaultCacheDir();

  final ProcessRunner runner;
  final FridaFetcher fetcher;
  final String cacheDir;

  static String defaultCacheDir() {
    final home =
        Platform.environment['HOME'] ?? Platform.environment['USERPROFILE'];
    if (home == null || home.isEmpty) {
      return p.join(Directory.systemTemp.path, 'secure_app', 'frida');
    }
    return p.join(home, '.secure_app', 'frida');
  }

  /// `arm64-v8a` and friends to the names frida publishes.
  static String fridaAbi(String deviceAbi) {
    final abi = deviceAbi.trim().toLowerCase();
    return switch (abi) {
      'arm64-v8a' => 'arm64',
      'armeabi-v7a' || 'armeabi' => 'arm',
      'x86_64' => 'x86_64',
      'x86' => 'x86',
      _ => abi.replaceAll('-', '_'),
    };
  }

  static Uri assetUri(String version, String abi) => Uri.parse(
        'https://github.com/frida/frida/releases/download/$version/frida-server-$version-android-$abi.xz',
      );

  String cachePath(String version, String abi) =>
      p.join(cacheDir, 'frida-server-$version-android-$abi');

  /// Returns the cached binary, downloading it first when it is not there.
  Future<FridaFetchResult> ensure(
      {required String version, required String abi}) async {
    final evidence = <String>[];
    final target = cachePath(version, abi);
    final cached = File(target);
    if (cached.existsSync() && cached.lengthSync() > 0) {
      evidence.add('cached: $target');
      return FridaFetchResult(path: target, evidence: evidence);
    }

    final uri = assetUri(version, abi);
    evidence.add('GET $uri');
    final asset = await fetcher.get(uri);
    if (!asset.ok) {
      return FridaFetchResult(
        reason:
            'the frida-server download failed (${asset.error ?? 'no response'}). '
            'Download $uri by hand and pass --frida-server <path>.',
        evidence: evidence,
      );
    }
    evidence.add('downloaded ${asset.bytes!.length} bytes');

    final decoded = await _unpack(asset.bytes!, target, evidence);
    if (decoded == null) {
      return FridaFetchResult(
        reason:
            'the frida-server archive could not be unpacked here: install xz (or unxz) and run again, '
            'or download $uri by hand and pass --frida-server <path>.',
        evidence: evidence,
      );
    }

    Directory(cacheDir).createSync(recursive: true);
    final file = File(target);
    file.writeAsBytesSync(decoded, flush: true);
    if (!Platform.isWindows) {
      final chmod = await runner.run('chmod', <String>['755', target],
          timeout: const Duration(seconds: 10));
      evidence.add('\$ chmod 755 $target -> ${chmod.exitCode}');
    }
    evidence.add('cached: $target');
    return FridaFetchResult(path: target, evidence: evidence);
  }

  /// xz is what frida publishes; gzip and plain binaries are handled in Dart.
  Future<List<int>?> _unpack(
      List<int> bytes, String target, List<String> evidence) async {
    if (bytes.length > 6 && bytes[0] == 0x1f && bytes[1] == 0x8b) {
      try {
        return gzip.decode(bytes);
      } on FormatException {
        return null;
      }
    }
    final isXz = bytes.length > 6 &&
        bytes[0] == 0xfd &&
        bytes[1] == 0x37 &&
        bytes[2] == 0x7a &&
        bytes[3] == 0x58;
    if (!isXz) return bytes; // Already a binary.

    Directory(cacheDir).createSync(recursive: true);
    final archive = File('$target.xz');
    archive.writeAsBytesSync(bytes, flush: true);
    final result = await runner.run('xz', <String>['-d', '-f', archive.path],
        timeout: const Duration(seconds: 60));
    evidence.add('\$ xz -d -f ${archive.path} -> ${result.exitCode}');
    if (!result.ok) {
      // Leave nothing half-done behind.
      if (archive.existsSync()) archive.deleteSync();
      return null;
    }
    final unpacked = File(target);
    if (!unpacked.existsSync()) return null;
    return unpacked.readAsBytesSync();
  }

  /// Path of the cached binary for this version and ABI, whether or not it
  /// exists yet. Used to tell the user where it will land.
  String describeCache() => cacheDir;
}

/// `frida --version`, used to pick the release that matches the installed frida.
Future<String?> installedFridaVersion(ProcessRunner runner) async {
  final result = await runner.run('frida', <String>['--version'],
      timeout: const Duration(seconds: 20));
  if (!result.ok) return null;
  final version = result.stdout.trim().split('\n').first.trim();
  if (!RegExp(r'^\d+\.\d+\.\d+').hasMatch(version)) return null;
  return version;
}
