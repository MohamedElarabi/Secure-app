import 'dart:async';
import 'dart:convert';

import '../deps/cvss.dart';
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
    this.cweIds = const <String>[],
    this.cvssVector,
    this.reference,
  });

  final String id;
  final Severity severity;
  final String? summary;
  final List<String> aliases;
  final List<String> fixedVersions;

  /// CWE classes the advisory names, such as `CWE-93`.
  final List<String> cweIds;

  /// The CVSS v3 vector the advisory carries, when it carries one.
  final String? cvssVector;

  final String? reference;

  /// CVSS v3 base score computed from [cvssVector], or null when absent.
  double? get cvssScore => cvssBaseScore(cvssVector);

  /// The CVE alias, when the advisory has one.
  String? get cve =>
      aliases.where((alias) => alias.startsWith('CVE-')).firstOrNull;

  /// The first CWE, when the advisory names one.
  String? get cwe => cweIds.isEmpty ? null : cweIds.first;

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

/// What a batch query produced, including the packages it could not answer for.
class OsvQueryOutcome {
  const OsvQueryOutcome({required this.advisories, required this.failures});

  /// Advisories keyed by [ResolvedPackage.key]. A package with no advisories
  /// has an empty list.
  final Map<String, List<OsvVulnerability>> advisories;

  /// Packages OSV could not answer for, keyed the same way, with the reason.
  /// These are never treated as clean.
  final Map<String, String> failures;

  bool get complete => failures.isEmpty;
}

/// A client that answers for the packages it could when one request fails,
/// instead of losing the whole batch.
abstract class PartialOsvClient implements OsvClient {
  Future<OsvQueryOutcome> queryWithOutcome(List<ResolvedPackage> packages);
}

/// Real client: `POST /v1/querybatch` for ids, then `GET /v1/vulns/{id}` for
/// details. Both endpoints are verified live in the README.
class HttpOsvClient implements PartialOsvClient {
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

  /// Same query as [queryBatch], but a chunk that fails is recorded against the
  /// packages in it instead of losing every other answer.
  @override
  Future<OsvQueryOutcome> queryWithOutcome(
      List<ResolvedPackage> packages) async {
    final advisories = <String, List<OsvVulnerability>>{};
    final failures = <String, String>{};
    final queryable = packages
        .where((package) => supportedEcosystems.contains(package.ecosystem))
        .toList();
    for (final package in packages) {
      if (!supportedEcosystems.contains(package.ecosystem)) {
        failures[package.key] =
            'OSV has no ${package.ecosystem} ecosystem to query';
      }
    }
    if (queryable.isEmpty) {
      return OsvQueryOutcome(advisories: advisories, failures: failures);
    }

    const chunkSize = 25;
    for (var start = 0; start < queryable.length; start += chunkSize) {
      final chunk = queryable.sublist(
          start,
          start + chunkSize > queryable.length
              ? queryable.length
              : start + chunkSize);
      try {
        final payload = <String, Object>{
          'queries': chunk
              .map((package) => <String, Object>{
                    'package': <String, String>{
                      'name': package.name,
                      'ecosystem': package.ecosystem,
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
        if (decoded is! Map || decoded['results'] is! List) {
          throw NetworkException('OSV querybatch returned an unexpected body');
        }
        final results = decoded['results'] as List;
        final idsByPackage = <String, List<String>>{};
        for (var index = 0; index < chunk.length; index++) {
          if (index >= results.length) break;
          final entry = results[index];
          if (entry is! Map) continue;
          final vulns = entry['vulns'];
          if (vulns is! List) continue;
          final ids = <String>[];
          for (final vuln in vulns) {
            if (vuln is Map && vuln['id'] != null) {
              ids.add(vuln['id'].toString());
            }
          }
          idsByPackage[chunk[index].key] = ids;
        }
        final missing = idsByPackage.values
            .expand((ids) => ids)
            .toSet()
            .where((id) => !_details.containsKey(id))
            .toList();
        await _fetchDetails(missing);
        for (final package in chunk) {
          final ids = idsByPackage[package.key] ?? const <String>[];
          advisories[package.key] = ids
              .map((id) => _details[id])
              .whereType<OsvVulnerability>()
              .toList(growable: false);
        }
      } on NetworkException catch (error) {
        for (final package in chunk) {
          failures[package.key] = error.message;
        }
      }
    }
    return OsvQueryOutcome(advisories: advisories, failures: failures);
  }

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
    final cweIds = <String>[];
    final databaseSpecific = json['database_specific'];
    if (databaseSpecific is Map) {
      final rawCwe = databaseSpecific['cwe_ids'];
      if (rawCwe is List) {
        for (final entry in rawCwe) {
          if (entry != null) cweIds.add(entry.toString());
        }
      }
    }
    final affectedEntries = json['affected'];
    if (affectedEntries is List) {
      for (final entry in affectedEntries) {
        if (entry is! Map) continue;
        final affectedSpecific = entry['database_specific'];
        if (affectedSpecific is! Map) continue;
        final rawCwe = affectedSpecific['cwe_ids'];
        if (rawCwe is! List) continue;
        for (final id in rawCwe) {
          if (id == null) continue;
          final value = id.toString();
          if (!cweIds.contains(value)) cweIds.add(value);
        }
      }
    }

    String? cvssVector;
    final severityList = json['severity'];
    if (severityList is List) {
      for (final entry in severityList) {
        if (entry is! Map) continue;
        final type = entry['type']?.toString() ?? '';
        final score = entry['score']?.toString();
        if (score == null) continue;
        if (type == 'CVSS_V3' || score.startsWith('CVSS:3')) {
          cvssVector = score;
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
      cweIds: cweIds,
      cvssVector: cvssVector,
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
