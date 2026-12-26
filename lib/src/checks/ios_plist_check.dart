import 'package:xml/xml.dart';

import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../util/plist.dart';
import '../models/severity.dart';

/// Checks Info.plist for App Transport Security and URL scheme problems.
///
/// Only XML plists are parsed. A binary plist from a built app is out of scope
/// for v0.1, which does not inspect binaries.
class IosPlistCheck extends Check {
  @override
  String get id => 'SA-IOS';

  @override
  List<String> get ruleIds => const <String>[
        'SA-IOS-ATS_ARBITRARY_LOADS',
        'SA-IOS-ATS_WEB_CONTENT',
        'SA-IOS-ATS_EXCEPTION',
        'SA-IOS-URL_SCHEME',
      ];

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final findings = <Finding>[];
    for (final file in context.basenameIs('Info.plist')) {
      findings.addAll(_checkPlist(context, file));
    }
    return findings;
  }

  List<Finding> _checkPlist(ScanContext context, SourceFile file) {
    final text = file.text;
    if (!text.contains('<plist')) return const <Finding>[];
    final XmlDocument document;
    try {
      document = XmlDocument.parse(text);
    } on XmlException catch (error) {
      context.skip(id, 'skip.parseFailed', params: <String, String>{
        'file': file.relativePath,
        'error': error.message,
      });
      return const <Finding>[];
    }

    final root = document.rootElement;
    final first = root.childElements.firstOrNull;
    if (first == null) return const <Finding>[];
    final parsed = plistValue(first);
    if (parsed is! Map) return const <Finding>[];

    final findings = <Finding>[];
    final lines = file.lines;

    final ats = parsed['NSAppTransportSecurity'];
    if (ats is Map) {
      if (ats['NSAllowsArbitraryLoads'] == true) {
        findings.add(Finding(
          checkId: id,
          ruleId: 'SA-IOS-ATS_ARBITRARY_LOADS',
          messageKey: 'IOS.ATS_ARBITRARY_LOADS',
          severity: Severity.high,
          masvs: 'MASVS-NETWORK-1',
          file: file.relativePath,
          line: _lineOf(lines, 'NSAllowsArbitraryLoads'),
          evidence: 'NSAllowsArbitraryLoads = true',
          referenceUrl:
              'https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity',
        ));
      }
      if (ats['NSAllowsArbitraryLoadsInWebContent'] == true) {
        findings.add(Finding(
          checkId: id,
          ruleId: 'SA-IOS-ATS_WEB_CONTENT',
          messageKey: 'IOS.ATS_WEB_CONTENT',
          severity: Severity.medium,
          masvs: 'MASVS-NETWORK-1',
          file: file.relativePath,
          line: _lineOf(lines, 'NSAllowsArbitraryLoadsInWebContent'),
          evidence: 'NSAllowsArbitraryLoadsInWebContent = true',
          referenceUrl:
              'https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity',
        ));
      }
      final exceptions = ats['NSExceptionDomains'];
      if (exceptions is Map) {
        for (final entry in exceptions.entries) {
          final domain = entry.key.toString();
          final settings = entry.value;
          if (settings is! Map) continue;
          if (settings['NSExceptionAllowsInsecureHTTPLoads'] != true) continue;
          findings.add(Finding(
            checkId: id,
            ruleId: 'SA-IOS-ATS_EXCEPTION',
            messageKey: 'IOS.ATS_EXCEPTION_DOMAIN',
            severity: Severity.medium,
            masvs: 'MASVS-NETWORK-1',
            file: file.relativePath,
            line: _lineOf(lines, domain),
            params: <String, String>{'domain': domain},
            evidence: '$domain allows insecure HTTP loads',
          ));
        }
      }
    }

    final urlTypes = parsed['CFBundleURLTypes'];
    if (urlTypes is List) {
      for (final entry in urlTypes) {
        if (entry is! Map) continue;
        final schemes = entry['CFBundleURLSchemes'];
        if (schemes is! List) continue;
        for (final scheme in schemes) {
          final value = scheme.toString();
          findings.add(Finding(
            checkId: id,
            ruleId: 'SA-IOS-URL_SCHEME',
            messageKey: 'IOS.URL_SCHEME',
            severity: Severity.low,
            masvs: 'MASVS-PLATFORM-1',
            file: file.relativePath,
            line: _lineOf(lines, value),
            params: <String, String>{'scheme': value},
            evidence: 'CFBundleURLSchemes includes $value',
            referenceUrl:
                'https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app',
          ));
        }
      }
    }

    return findings;
  }

  static int? _lineOf(List<String> lines, String needle) {
    for (var index = 0; index < lines.length; index++) {
      if (lines[index].contains(needle)) return index + 1;
    }
    return null;
  }
}
