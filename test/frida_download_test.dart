import 'dart:convert';
import 'dart:io';

import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

/// Answers downloads from memory.
class FakeFetcher implements FridaFetcher {
  FakeFetcher({this.bytes, this.statusCode = 200, this.error});

  final List<int>? bytes;
  final int statusCode;
  final String? error;
  final List<Uri> requested = <Uri>[];

  @override
  Future<FridaAsset> get(Uri uri) async {
    requested.add(uri);
    return FridaAsset(bytes: bytes, statusCode: statusCode, error: error);
  }
}

void main() {
  late Directory cache;
  setUp(() {
    cache = Directory.systemTemp.createTempSync('frida_cache_');
  });
  tearDown(() => cache.deleteSync(recursive: true));

  test('a device ABI maps to the name frida publishes', () {
    expect(FridaDownloader.fridaAbi('arm64-v8a'), 'arm64');
    expect(FridaDownloader.fridaAbi('armeabi-v7a'), 'arm');
    expect(FridaDownloader.fridaAbi('x86_64'), 'x86_64');
    expect(FridaDownloader.fridaAbi('x86'), 'x86');
  });

  test('the asset URL points at the official release', () {
    final uri = FridaDownloader.assetUri('16.5.9', 'arm64');
    expect(uri.toString(),
        'https://github.com/frida/frida/releases/download/16.5.9/frida-server-16.5.9-android-arm64.xz');
  });

  test('a gzip asset is unpacked, written to the cache and reused', () async {
    final payload = utf8.encode('frida-server binary');
    final fetcher = FakeFetcher(bytes: gzip.encode(payload));
    final runner = ScriptedProcessRunner((command) => null);
    final downloader =
        FridaDownloader(runner: runner, fetcher: fetcher, cacheDir: cache.path);

    final first = await downloader.ensure(version: '16.5.9', abi: 'arm64');
    expect(first.ok, isTrue);
    expect(File(first.path!).readAsBytesSync(), payload);
    expect(fetcher.requested, hasLength(1));

    final second = await downloader.ensure(version: '16.5.9', abi: 'arm64');
    expect(second.ok, isTrue);
    expect(fetcher.requested, hasLength(1), reason: 'the cache must be reused');
    expect(second.evidence.any((line) => line.startsWith('cached:')), isTrue);
  });

  test('an xz asset is unpacked with the xz command', () async {
    final xzMagic = <int>[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x01];
    final target = '${cache.path}/frida-server-16.5.9-android-arm64';
    final runner = ScriptedProcessRunner((command) {
      if (command.startsWith('xz -d -f')) {
        File(target).writeAsBytesSync(utf8.encode('unpacked'));
        File('$target.xz').deleteSync();
        return ScriptedProcessRunner.out('');
      }
      return null;
    });
    final downloader = FridaDownloader(
        runner: runner,
        fetcher: FakeFetcher(bytes: xzMagic),
        cacheDir: cache.path);
    final result = await downloader.ensure(version: '16.5.9', abi: 'arm64');
    expect(result.ok, isTrue);
    expect(File(result.path!).readAsStringSync(), 'unpacked');
    expect(runner.commands.any((command) => command.startsWith('xz -d -f')),
        isTrue);
  });

  test('a missing xz command is a stated failure, not a crash', () async {
    final xzMagic = <int>[0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x01];
    final runner = ScriptedProcessRunner((command) {
      if (command.startsWith('xz -d -f')) {
        return ScriptedProcessRunner.out('', exitCode: 127);
      }
      return null;
    });
    final downloader = FridaDownloader(
        runner: runner,
        fetcher: FakeFetcher(bytes: xzMagic),
        cacheDir: cache.path);
    final result = await downloader.ensure(version: '16.5.9', abi: 'arm64');
    expect(result.ok, isFalse);
    expect(result.reason, contains('xz'));
  });

  test('a failed download states the URL to fetch by hand', () async {
    final downloader = FridaDownloader(
      runner: ScriptedProcessRunner((command) => null),
      fetcher: FakeFetcher(statusCode: 404, error: 'HTTP 404'),
      cacheDir: cache.path,
    );
    final result = await downloader.ensure(version: '16.5.9', abi: 'arm64');
    expect(result.ok, isFalse);
    expect(result.reason, contains('HTTP 404'));
    expect(result.reason, contains('github.com/frida/frida/releases'));
  });

  test('the installed frida version is read from the CLI', () async {
    final runner = ScriptedProcessRunner((command) {
      if (command == 'frida --version') {
        return ScriptedProcessRunner.out('16.5.9\n');
      }
      return null;
    });
    expect(await installedFridaVersion(runner), '16.5.9');
    expect(
        await installedFridaVersion(ScriptedProcessRunner((command) => null)),
        isNull);
  });
}
