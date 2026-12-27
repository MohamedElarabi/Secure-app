import 'dart:convert';

import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';
import 'pinning_fixtures.dart';

const String pubspec = '''name: demo_app
dependencies:
  flutter:
    sdk: flutter
''';

const String androidConfig = '''<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.demo.test</domain>
        <pin-set expiration="2027-06-30">
            <pin digest="SHA-256">LEAF_SPKI</pin>
            <pin digest="SHA-256">fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
''';

/// Returns fixed chains per host, or a failure, without touching the network.
class FakeTlsProbe implements TlsProbe {
  FakeTlsProbe(
      {this.chains = const <String, List<List<int>>>{},
      this.error,
      this.complete = true});

  FakeTlsProbe.withLeaf()
      : chains = <String, List<List<int>>>{
          'api.demo.test': <List<int>>[
            derOf(leafDerBase64),
            derOf(interDerBase64)
          ],
        },
        error = null,
        complete = true;

  FakeTlsProbe.failure(String message)
      : chains = const <String, List<List<int>>>{},
        error = message,
        complete = false;

  final Map<String, List<List<int>>> chains;
  final String? error;
  final bool complete;

  final List<String> requested = <String>[];

  @override
  Future<TlsChain> fetch(String host, int port) async {
    requested.add('$host:$port');
    if (error != null) return TlsChain.failed(error);
    return TlsChain(
        certificates: chains[host] ?? const <List<int>>[], complete: complete);
  }
}

List<int> derOf(String base64Value) => base64.decode(base64Value);

Future<ScanResult> runPinCheck(
  TlsProbe probe, {
  Map<String, String> files = const <String, String>{},
  bool offline = false,
  Map<String, List<String>> pins = const <String, List<String>>{},
}) async {
  final dir = createProject(<String, String>{
    'pubspec.yaml': pubspec,
    'lib/main.dart': "void main() {}\n",
    ...files,
  });
  addTearDown(() => dir.deleteSync(recursive: true));
  final config = Config.parse('offline: $offline\n').copyWith(pins: pins);
  final context = contextFor(dir, config: config);
  return ScanEngine(
      config: config,
      checks: <Check>[PinVerifyCheck(probe: probe)]).scan(context);
}

Map<String, String> androidWith(String pin) => <String, String>{
      'android/app/src/main/res/xml/network_security_config.xml':
          androidConfig.replaceFirst('LEAF_SPKI', pin),
    };

String dartWith(
        {required String host, required List<String> pins, String? hashing}) =>
    '''
const String apiBase = 'https://$host';

${hashing ?? ''}
final pinner = CertificatePinner(
  certificatePins: {
    '$host': <String>[${pins.map((pin) => "'$pin'").join(', ')}],
  },
);
''';

void main() {
  group('SPKI digests', () {
    test('a real certificate yields the SPKI digest openssl computes', () {
      expect(spkiSha256Base64(derOf(leafDerBase64)), leafSpkiSha256);
      expect(spkiSha256Base64(derOf(interDerBase64)), interSpkiSha256);
      expect(
          certificateSha256Base64(derOf(leafDerBase64)), leafCertificateSha256);
      expect(leafCertificateSha256, isNot(leafSpkiSha256));
    });

    test('a blob that is not a certificate is rejected', () {
      expect(() => certificateSpki(utf8.encode('not a certificate')),
          throwsA(isA<DerFormatException>()));
    });
  });

  group('pin shapes', () {
    Future<List<PinTarget>> targetsOf(Map<String, String> files) async {
      final dir =
          createProject(<String, String>{'pubspec.yaml': pubspec, ...files});
      addTearDown(() => dir.deleteSync(recursive: true));
      return PinExtractor.extract(contextFor(dir).files).targets;
    }

    test('Android pin-set', () async {
      final targets = await targetsOf(androidWith(leafSpkiSha256));
      expect(targets.single.host, 'api.demo.test');
      expect(targets.single.pins, hasLength(2));
      expect(targets.single.pins.first.mode, PinDigestMode.spki);
    });

    test('iOS pinned ATS domains', () async {
      final targets = await targetsOf(<String, String>{
        'ios/Runner/Info.plist': '''
<plist version="1.0">
<dict>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSPinnedDomains</key>
    <dict>
      <key>api.demo.test</key>
      <dict>
        <key>NSPinnedCAIdentities</key>
        <array>
          <dict><key>SPKI-SHA256-BASE64</key><string>$leafSpkiSha256</string></dict>
        </array>
      </dict>
    </dict>
  </dict>
</dict>
</plist>
''',
      });
      expect(targets.single.host, 'api.demo.test');
      expect(targets.single.pins.single.mode, PinDigestMode.spki);
    });

    test('Dart sha256/ literal', () async {
      final targets = await targetsOf(<String, String>{
        'lib/pins.dart': dartWith(
            host: 'api.demo.test', pins: <String>['sha256/$leafSpkiSha256']),
      });
      expect(targets.single.host, 'api.demo.test');
      expect(
          targets.single.pins.single.value, normalizePinValue(leafSpkiSha256));
    });

    test('bare uppercase hex', () async {
      final hex = spkiSha256Hex(derOf(leafDerBase64)).toUpperCase();
      final targets = await targetsOf(<String, String>{
        'lib/pins.dart': dartWith(host: 'api.demo.test', pins: <String>[hex]),
      });
      expect(targets.single.pins.single.value, hex.toLowerCase());
    });

    test('colon separated hex', () async {
      final hex = spkiSha256Hex(derOf(leafDerBase64));
      final colon = <String>[
        for (var index = 0; index < hex.length; index += 2)
          hex.substring(index, index + 2),
      ].join(':').toUpperCase();
      final targets = await targetsOf(<String, String>{
        'lib/pins.dart': dartWith(host: 'api.demo.test', pins: <String>[colon]),
      });
      expect(targets.single.pins.single.value, hex);
    });

    test('a const list with one host in the file', () async {
      final targets = await targetsOf(<String, String>{
        'lib/pins.dart': '''
const String apiHost = 'https://api.demo.test';
const List<String> PIN_SHA256 = <String>[
  '$leafSpkiSha256',
  'fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE=',
];
final pinner = CertificatePinner(pins: PIN_SHA256);
''',
      });
      expect(targets.single.host, 'api.demo.test');
      expect(targets.single.pins, hasLength(2));
    });

    test('a map keyed by host, one target per host', () async {
      final targets = await targetsOf(<String, String>{
        'lib/pins.dart': '''
final pins = <String, List<String>>{
  'api.demo.test': <String>['$leafSpkiSha256'],
  'cdn.demo.test': <String>['$interSpkiSha256'],
};
final pinner = CertificatePinner(certificatePins: pins);
''',
      });
      expect(targets.map((target) => target.host).toSet(),
          <String>{'api.demo.test', 'cdn.demo.test'});
    });

    test('a JSON config file keyed by host', () async {
      final targets = await targetsOf(<String, String>{
        'assets/config/security.json': '''
{
  "api": {
    "baseUrl": "https://api.demo.test",
    "pins": ["$leafSpkiSha256"]
  }
}
''',
      });
      expect(targets.single.host, 'api.demo.test');
      expect(
          targets.single.pins.single.value, normalizePinValue(leafSpkiSha256));
    });

    test('an env file with a host and a pin', () async {
      final targets = await targetsOf(<String, String>{
        'config/production.env':
            'API_HOST=api.demo.test\nAPI_PIN_SHA256=$leafSpkiSha256\n',
      });
      expect(targets.single.host, 'api.demo.test');
      expect(targets.single.pins, hasLength(1));
    });

    test('base-config pins are kept for every host', () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml': pubspec,
        'android/app/src/main/res/xml/network_security_config.xml': '''
<network-security-config>
  <base-config>
    <pin-set><pin digest="SHA-256">$leafSpkiSha256</pin></pin-set>
  </base-config>
</network-security-config>
''',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final extraction = PinExtractor.extract(contextFor(dir).files);
      expect(extraction.baseConfigPins, hasLength(1));
    });

    test('a runtime value is reported, never guessed', () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml': pubspec,
        'lib/config.dart': '''
class AppConfig {
  Fingerprint get fingerPrint => Fingerprint(configuredApp['fingerprint']);
}
''',
        'lib/api.dart': '''
final pinner = CertificatePinner(pins: AppConfig().configuredApp.fingerPrint.value);
''',
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final extraction = PinExtractor.extract(contextFor(dir).files);
      expect(extraction.targets, isEmpty);
      expect(extraction.unverified, isNotEmpty);
      expect(extraction.unverified.first.reason, contains('--pin'));
    });
  });

  group('digest modes', () {
    test('an SPKI pin matches, and the evidence names the mode', () async {
      final result = await runPinCheck(FakeTlsProbe.withLeaf(),
          files: androidWith(leafSpkiSha256));
      expect(result.findings, isEmpty);
      expect(result.protectionStatus.single.evidence,
          contains('SubjectPublicKeyInfo'));
    });

    test('a whole-certificate pin matches when the code hashes the DER',
        () async {
      final result = await runPinCheck(
        FakeTlsProbe.withLeaf(),
        files: <String, String>{
          'lib/pins.dart': dartWith(
            host: 'api.demo.test',
            pins: <String>[leafCertificateSha256],
            hashing: 'final digest = sha256.convert(certificate.der);',
          ),
        },
      );
      expect(result.findings, isEmpty);
      expect(result.protectionStatus.single.evidence,
          contains('whole certificate'));
    });

    test('an SPKI pin against certificate-hashing code is a real mismatch',
        () async {
      final result = await runPinCheck(
        FakeTlsProbe.withLeaf(),
        files: <String, String>{
          'lib/pins.dart': dartWith(
            host: 'api.demo.test',
            pins: <String>[leafSpkiSha256],
            hashing: 'final digest = sha256.convert(certificate.der);',
          ),
        },
      );
      expect(result.findings.single.ruleId, 'SA-PIN-MISMATCH');
      expect(result.findings.single.severity, Severity.critical);
    });

    test('when the mode is unknown both are tried, and the match says which',
        () async {
      final result = await runPinCheck(
        FakeTlsProbe.withLeaf(),
        files: <String, String>{
          'assets/config/security.json':
              '{"api": {"baseUrl": "https://api.demo.test", "pins": ["$leafCertificateSha256"]}}',
        },
      );
      expect(result.findings, isEmpty);
      expect(result.protectionStatus.single.evidence,
          contains('whole certificate'));
    });

    test('a mismatch says which modes were compared', () async {
      final result = await runPinCheck(FakeTlsProbe.withLeaf(),
          files: androidWith(otherSpkiSha256));
      expect(result.findings.single.evidence, contains('SubjectPublicKeyInfo'));
    });
  });

  group('verdicts', () {
    test('a backup pin counts', () async {
      final result = await runPinCheck(
        FakeTlsProbe.withLeaf(),
        files: <String, String>{
          'lib/pins.dart': dartWith(
            host: 'api.demo.test',
            pins: <String>[otherSpkiSha256, leafSpkiSha256],
          ),
        },
      );
      expect(result.findings, isEmpty);
    });

    test('each host gets its own verdict', () async {
      final probe = FakeTlsProbe(chains: <String, List<List<int>>>{
        'api.demo.test': <List<int>>[derOf(leafDerBase64)],
        'cdn.demo.test': <List<int>>[derOf(interDerBase64)],
      });
      final result = await runPinCheck(
        probe,
        files: <String, String>{
          'lib/pins.dart': '''
final pins = <String, List<String>>{
  'api.demo.test': <String>['$leafSpkiSha256'],
  'cdn.demo.test': <String>['$otherSpkiSha256'],
};
final pinner = CertificatePinner(certificatePins: pins);
''',
        },
      );
      expect(probe.requested.toSet(),
          <String>{'api.demo.test:443', 'cdn.demo.test:443'});
      expect(result.findings.single.evidence, contains('cdn.demo.test'));
      expect(result.protectionStatus.where((status) => status.detected),
          hasLength(1));
    });

    test('a network failure is inconclusive, never a finding', () async {
      final result = await runPinCheck(
          FakeTlsProbe.failure('connection refused'),
          files: androidWith(leafSpkiSha256));
      expect(result.findings, isEmpty);
      expect(result.protectionStatus.single.evidence,
          contains('connection refused'));
    });

    test('a leaf-only chain cannot prove a mismatch', () async {
      final probe = FakeTlsProbe(
        chains: <String, List<List<int>>>{
          'api.demo.test': <List<int>>[derOf(leafDerBase64)],
        },
        complete: false,
      );
      final result =
          await runPinCheck(probe, files: androidWith(interSpkiSha256));
      expect(result.findings, isEmpty);
      expect(result.protectionStatus.single.evidence,
          contains('cannot be ruled out'));
    });

    test('certificates that do not parse are inconclusive', () async {
      final probe = FakeTlsProbe(chains: <String, List<List<int>>>{
        'api.demo.test': <List<int>>[utf8.encode('garbage')],
      });
      final result =
          await runPinCheck(probe, files: androidWith(leafSpkiSha256));
      expect(result.findings, isEmpty);
      expect(result.protectionStatus.single.evidence,
          contains('could not be parsed'));
    });

    test('offline mode skips the check and never fails', () async {
      final probe = FakeTlsProbe.withLeaf();
      final result = await runPinCheck(probe,
          files: androidWith(otherSpkiSha256), offline: true);
      expect(result.findings, isEmpty);
      expect(probe.requested, isEmpty);
      expect(result.skipped.single.reasonKey, 'skip.offline');
    });
  });

  group('configuration', () {
    test('pins in secure_app.yaml, list form', () {
      final config = Config.parse('pins:\n  - api.demo.test=AA,BB\n');
      expect(config.pins['api.demo.test'], <String>['AA', 'BB']);
    });

    test('pins in secure_app.yaml, map form', () {
      final config =
          Config.parse('pins:\n  api.demo.test:\n    - AA\n    - BB\n');
      expect(config.pins['api.demo.test'], <String>['AA', 'BB']);
    });

    test('a malformed pin argument is rejected', () {
      expect(Config.parsePinArgument('nohost'), isNull);
      expect(Config.parsePinArgument('=AA'), isNull);
      expect(Config.parsePinArgument('host='), isNull);
      final parsed = Config.parsePinArgument('api.demo.test=AA,BB')!;
      expect(parsed.$1, 'api.demo.test');
      expect(parsed.$2, <String>['AA', 'BB']);
    });
  });

  group('a banking PIN is not a certificate pin', () {
    Future<ScanResult> scanBanking() async {
      final config = Config.parse('offline: false\n');
      final context = ScanContext.create('test/fixtures/banking_flutter_app',
          config: config);
      return ScanEngine(
              config: config,
              checks: <Check>[PinVerifyCheck(probe: FakeTlsProbe.withLeaf())])
          .scan(context);
    }

    test('the extractor finds nothing to check', () {
      final config = Config.parse('offline: false\n');
      final context = ScanContext.create('test/fixtures/banking_flutter_app',
          config: config);
      final extraction = PinExtractor.extract(context.files);
      expect(extraction.targets, isEmpty);
      expect(extraction.unverified, isEmpty);
    });

    test('the check reports nothing at all', () async {
      final result = await scanBanking();
      expect(result.findings.where((finding) => finding.checkId == 'SA-PIN'),
          isEmpty);
      expect(
          result.protectionStatus
              .where((status) => status.area == 'pinning.live'),
          isEmpty);
    });
  });

  group('not-checked output', () {
    test('is capped at three lines with a count for the rest', () async {
      final sites = <String, String>{};
      for (var index = 0; index < 5; index++) {
        sites['lib/api$index.dart'] = '''
final pinner$index = CertificatePinner(pins: AppConfig().configuredApp.fingerPrint.value);
''';
      }
      final result = await runPinCheck(FakeTlsProbe.withLeaf(), files: sites);
      final notes = result.findings
          .where((finding) => finding.ruleId == 'SA-PIN-NOT_CHECKED')
          .toList();
      expect(notes, hasLength(3));
      final statuses = result.protectionStatus
          .map((status) => status.evidence ?? '')
          .toList();
      expect(statuses.any((line) => line.contains('and 2 more')), isTrue);
    });
  });

  group('pins the scan cannot read', () {
    test('a runtime pin is reported as not checked, with the line', () async {
      final result = await runPinCheck(
        FakeTlsProbe.withLeaf(),
        files: <String, String>{
          'lib/api.dart': '''
final pinner = CertificatePinner(pins: AppConfig().configuredApp.fingerPrint.value);
''',
        },
      );
      final finding = result.findings.single;
      expect(finding.ruleId, 'SA-PIN-NOT_CHECKED');
      expect(finding.severity, Severity.info);
      expect(finding.file, 'lib/api.dart');
      expect(finding.line, 1);
      expect(finding.evidence, contains('--pin'));
      expect(result.protectionStatus.single.detected, isFalse);
    });

    test('--pin supplies the value the scan cannot read', () async {
      final probe = FakeTlsProbe.withLeaf();
      final result = await runPinCheck(
        probe,
        files: <String, String>{
          'lib/api.dart': '''
final pinner = CertificatePinner(pins: AppConfig().configuredApp.fingerPrint.value);
''',
        },
        pins: <String, List<String>>{
          'api.demo.test': <String>[leafSpkiSha256],
        },
      );
      expect(probe.requested, <String>['api.demo.test:443']);
      expect(result.findings, isEmpty);
      expect(result.protectionStatus.any((status) => status.detected), isTrue);
      // The runtime value is still reported as not read, in the summary only.
      expect(
          result.protectionStatus
              .any((status) => (status.evidence ?? '').contains('runtime')),
          isTrue);
    });

    test('--pin with a wrong value reports a mismatch', () async {
      final result = await runPinCheck(
        FakeTlsProbe.withLeaf(),
        pins: <String, List<String>>{
          'api.demo.test': <String>[otherSpkiSha256],
        },
      );
      expect(result.findings.single.ruleId, 'SA-PIN-MISMATCH');
      expect(result.findings.single.file, 'secure_app configuration');
    });
  });
}
