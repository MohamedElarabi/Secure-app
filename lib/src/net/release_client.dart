import 'dart:convert';

import 'http_client.dart';

/// Looks up the newest published release date for a package.
abstract class ReleaseClient {
  Future<DateTime?> latestRelease(String name, String ecosystem);

  void close();
}

/// pub.dev and npm registry lookups, both documented in the README.
class HttpReleaseClient implements ReleaseClient {
  HttpReleaseClient({
    JsonHttpClient? http,
    Uri? pubBaseUri,
    Uri? npmBaseUri,
  })  : _http = http ?? JsonHttpClient(),
        pubBaseUri = pubBaseUri ?? defaultPubBaseUri,
        npmBaseUri = npmBaseUri ?? defaultNpmBaseUri;

  static final Uri defaultPubBaseUri =
      Uri.parse('https://pub.dev/api/packages/');
  static final Uri defaultNpmBaseUri = Uri.parse('https://registry.npmjs.org/');

  final JsonHttpClient _http;
  final Uri pubBaseUri;
  final Uri npmBaseUri;

  @override
  Future<DateTime?> latestRelease(String name, String ecosystem) async {
    try {
      switch (ecosystem) {
        case 'Pub':
          return await _pubLatest(name);
        case 'npm':
          return await _npmLatest(name);
        default:
          return null;
      }
    } on NetworkException {
      return null;
    } on FormatException {
      return null;
    }
  }

  Future<DateTime?> _pubLatest(String name) async {
    final response =
        await _http.get(pubBaseUri.resolve(Uri.encodeComponent(name)));
    if (!response.isSuccess) return null;
    final decoded = jsonDecode(response.body);
    if (decoded is! Map) return null;
    final latest = decoded['latest'];
    if (latest is! Map) return null;
    final published = latest['published'];
    if (published is! String) return null;
    return DateTime.tryParse(published);
  }

  Future<DateTime?> _npmLatest(String name) async {
    final response =
        await _http.get(npmBaseUri.resolve(Uri.encodeComponent(name)));
    if (!response.isSuccess) return null;
    final decoded = jsonDecode(response.body);
    if (decoded is! Map) return null;
    final tags = decoded['dist-tags'];
    if (tags is! Map) return null;
    final latestVersion = tags['latest'];
    if (latestVersion is! String) return null;
    final time = decoded['time'];
    if (time is! Map) return null;
    final published = time[latestVersion];
    if (published is! String) return null;
    return DateTime.tryParse(published);
  }

  @override
  void close() => _http.close();
}
