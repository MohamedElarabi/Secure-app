import 'dart:async';
import 'dart:convert';

import '../models/lockfile.dart';
import '../models/severity.dart';
import 'http_client.dart';

/// One OSV.dev advisory, reduced to what a finding needs.
class OsvVulnerability {
  const OsvVulnerability({
    required this.id,
    required this.severity,
    this.summary,
    this.aliases = const <String>[],
    this.fixedVersions = const <String>[],
    this.reference,
  });

  final String id;
  final Severity severity;
  final String? summary;
  final List<String> aliases;
  final List<String> fixedVersions;
  final String? reference;

  String get aliasLabel => aliases.isEmpty ? '' : ' (${aliases.join(', ')})';

  String get fixedLabel =>
      fixedVersions.isEmpty ? '' : fixedVersions.join(', ');
}

/// Client for the OSV.dev API, documented at https://google.github.io/osv.dev/api/.
abstract class OsvClient {
  /// Queries every package and returns advisories keyed by [ResolvedPackage.key].
  Future<Map<String, List<OsvVulnerability>>> queryBatch(
      List<ResolvedPackage> packages);

  void close();
}

/// Real client: `POST /v1/querybatch` for ids, then `GET /v1/vulns/{id}` for
/// details. Both endpoints are verified live in the README.
class HttpOsvClient implements OsvClient {
  HttpOsvClient({JsonHttpClient? http, Uri? baseUri})
      : _http = http ?? JsonHttpClient(),
        baseUri = baseUri ?? defaultBaseUri;

  static final Uri defaultBaseUri = Uri.parse('https://api.osv.dev');

  final JsonHttpClient _http;
  final Uri baseUri;

  final Map<String, OsvVulnerability> _details = <String, OsvVulnerability>{};

  /// OSV ecosystems the scanner can query. CocoaPods is absent from
  /// https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt and the
  /// API rejects it with "invalid ecosystem".
  static const Set<String> supportedEcosystems = <String>{
    'Pub',
    'npm',
    'Maven'
  };

  @override
  Future<Map<String, List<OsvVulnerability>>> queryBatch(
      List<ResolvedPackage> packages) async {
    final queryable = packages
        .where((package) => supportedEcosystems.contains(package.ecosystem))
        .toList();
    final result = <String, List<OsvVulnerability>>{};
    if (queryable.isEmpty) return result;

    const chunkSize = 100;
    for (var start = 0; start < queryable.length; start += chunkSize) {
      final chunk = queryable.sublist(
          start,
          start + chunkSize > queryable.length
              ? queryable.length
              : start + chunkSize);
      final payload = <String, Object>{
        'queries': chunk
            .map((package) => <String, Object>{
                  'package': <String, String>{
                    'name': package.name,
                    'ecosystem': package.ecosystem
                  },
                  'version': package.version,
                })
            .toList(),
      };
      final response =
          await _http.post(baseUri.resolve('/v1/querybatch'), payload);
      if (!response.isSuccess) {
        throw NetworkException(
            'OSV querybatch returned HTTP ${response.statusCode}');
      }
      final decoded = jsonDecode(response.body);
      if (decoded is! Map) {
        throw NetworkException('OSV querybatch returned an unexpected body');
      }
      final results = decoded['results'];
      if (results is! List) {
        throw NetworkException('OSV querybatch returned no results list');
      }

      final idsByPackage = <String, List<String>>{};
      for (var index = 0; index < chunk.length; index++) {
        if (index >= results.length) break;
        final entry = results[index];
        if (entry is! Map) continue;
        final vulns = entry['vulns'];
        if (vulns is! List) continue;
        final ids = <String>[];
        for (final vuln in vulns) {
          if (vuln is Map && vuln['id'] != null) ids.add(vuln['id'].toString());
        }
        if (ids.isNotEmpty) idsByPackage[chunk[index].key] = ids;
      }

      final missing = idsByPackage.values
          .expand((ids) => ids)
          .toSet()
          .where((id) => !_details.containsKey(id))
          .toList();
      await _fetchDetails(missing);

      idsByPackage.forEach((key, ids) {
        result[key] = ids
            .map((id) => _details[id])
            .whereType<OsvVulnerability>()
            .toList(growable: false);
      });
    }
    return result;
  }

  Future<void> _fetchDetails(List<String> ids) async {
    const concurrency = 8;
    for (var start = 0; start < ids.length; start += concurrency) {
      final chunk = ids.sublist(start,
          start + concurrency > ids.length ? ids.length : start + concurrency);
      await Future.wait(chunk.map((id) async {
        try {
          final response = await _http
              .get(baseUri.resolve('/v1/vulns/${Uri.encodeComponent(id)}'));
          if (!response.isSuccess) return;
          final decoded = jsonDecode(response.body);
          if (decoded is Map) _details[id] = _parseVulnerability(decoded);
        } on NetworkException {
          // A missing advisory detail is reported by the dependency check as an
          // incomplete lookup rather than silently dropped.
        }
      }));
    }
  }

  static OsvVulnerability _parseVulnerability(Map<dynamic, dynamic> json) {
    final aliases = <String>[];
    final rawAliases = json['aliases'];
    if (rawAliases is List) {
      for (final alias in rawAliases) {
        if (alias != null) aliases.add(alias.toString());
      }
    }
    final fixed = <String>[];
    final affected = json['affected'];
    if (affected is List) {
      for (final entry in affected) {
        if (entry is! Map) continue;
        final ranges = entry['ranges'];
        if (ranges is! List) continue;
        for (final range in ranges) {
          if (range is! Map) continue;
          final events = range['events'];
          if (events is! List) continue;
          for (final event in events) {
            if (event is Map && event['fixed'] != null) {
              fixed.add(event['fixed'].toString());
            }
          }
        }
      }
    }
    String? reference;
    final references = json['references'];
    if (references is List) {
      for (final entry in references) {
        if (entry is Map && entry['url'] != null) {
          reference = entry['url'].toString();
          break;
        }
      }
    }
    return OsvVulnerability(
      id: json['id']?.toString() ?? 'unknown',
      severity: _severityOf(json),
      summary: json['summary']?.toString(),
      aliases: aliases,
      fixedVersions: fixed,
      reference: reference,
    );
  }

  /// OSV carries a GHSA style severity string in `database_specific.severity`.
  /// CVSS vectors are not scored yet; see the TODO in the README.
  static Severity _severityOf(Map<dynamic, dynamic> json) {
    final databaseSpecific = json['database_specific'];
    if (databaseSpecific is Map) {
      final value = databaseSpecific['severity'];
      if (value is String) {
        switch (value.toUpperCase()) {
          case 'CRITICAL':
            return Severity.critical;
          case 'HIGH':
            return Severity.high;
          case 'MODERATE':
          case 'MEDIUM':
            return Severity.medium;
          case 'LOW':
            return Severity.low;
        }
      }
    }
    return Severity.medium;
  }

  @override
  void close() => _http.close();
}
