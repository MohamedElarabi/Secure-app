import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const String pubspec = '''name: demo_app
dependencies:
  flutter:
    sdk: flutter
''';

/// A source file that carries a session and a payment, so the check has
/// something to protect.
const String appWithSensitiveFlow = '''
import 'package:flutter/material.dart';

class Api {
  Future<void> signIn(String user, String password) async {}
  Future<void> pay(String cardNumber) async {}
}
''';

/// Runs the protection check alone and returns its findings.
Future<List<Finding>> protectFindings(
  Map<String, String> files, {
  DateTime? now,
}) async {
  final dir = createProject(<String, String>{
    'pubspec.yaml': pubspec,
    'lib/main.dart': appWithSensitiveFlow,
    ...files,
  });
  addTearDown(() => dir.deleteSync(recursive: true));
  final config = Config.parse('offline: true\n');
  final context = ScanContext.create(dir.path,
      config: config, now: now ?? DateTime(2026, 12, 25));
  final result =
      await ScanEngine(config: config, checks: <Check>[ProtectionCheck()])
          .scan(context);
  return result.findings;
}

List<String> rulesOf(List<Finding> findings) =>
    findings.map((finding) => finding.ruleId).toList();

const String pinnedConfig = '''<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config>
        <domain includeSubdomains="true">api.demo.test</domain>
        <pin-set expiration="2027-06-30">
            <pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>
            <pin digest="SHA-256">fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
''';

const String singlePinConfig = '''<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.demo.test</domain>
        <pin-set>
            <pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
''';

const String expiredPinConfig = '''<network-security-config>
    <domain-config>
        <domain includeSubdomains="true">api.demo.test</domain>
        <pin-set expiration="2025-01-01">
            <pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>
            <pin digest="SHA-256">fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
''';

const String nscPath =
    'android/app/src/main/res/xml/network_security_config.xml';

void main() {
  group('Certificate pinning', () {
    test('absent pinning is reported as not detected, at high', () async {
      final findings = await protectFindings(const <String, String>{});
      final finding = findings
          .singleWhere((item) => item.ruleId == 'SA-PROTECT-NO_PINNING');
      expect(finding.severity, Severity.high);
      expect(finding.masvs, 'MASVS-NETWORK-2');
      expect(L10n('en').t('${finding.messageKey}.title'),
          contains('not detected'));
      expect(L10n('en').t('${finding.messageKey}.why'),
          contains('not proven absent'));
    });

    test('a pin set with a backup pin is not reported', () async {
      final findings =
          await protectFindings(<String, String>{nscPath: pinnedConfig});
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-NO_PINNING')));
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-NO_BACKUP_PIN')));
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-PIN_EXPIRED')));
    });

    test('importing a pinning package is not pinning', () async {
      final findings = await protectFindings(<String, String>{
        'lib/pinning.dart':
            "import 'package:http_certificate_pinning/http_certificate_pinning.dart';\n",
      });
      expect(rulesOf(findings), contains('SA-PROTECT-NO_PINNING'));
    });

    test('calling the pinning API counts as pinning', () async {
      final findings = await protectFindings(<String, String>{
        'lib/pinning.dart': '''
Future<void> call() {
  SecureHttpClient.checkConnexion(allowedSHA1Fingerprints: const ['aa']);
  return Future<void>.value();
}
''',
      });
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-NO_PINNING')));
    });

    test(
        'accepting every certificate is reported as disabled pinning, at critical',
        () async {
      final findings = await protectFindings(<String, String>{
        'lib/pinning.dart': '''
import 'package:http_certificate_pinning/http_certificate_pinning.dart';

void configure(HttpClient client) {
  client.badCertificateCallback = (cert, host, port) => true;
}
''',
      });
      final finding = findings
          .singleWhere((item) => item.ruleId == 'SA-PROTECT-PINNING_DISABLED');
      expect(finding.severity, Severity.critical);
      expect(finding.line, 4);
    });

    test('a single pin is reported as no backup pin, at medium', () async {
      final findings =
          await protectFindings(<String, String>{nscPath: singlePinConfig});
      final finding = findings
          .singleWhere((item) => item.ruleId == 'SA-PROTECT-NO_BACKUP_PIN');
      expect(finding.severity, Severity.medium);
      expect(finding.params['count'], '1');
    });

    test('an expired pin set is reported, at medium', () async {
      final findings =
          await protectFindings(<String, String>{nscPath: expiredPinConfig});
      final finding = findings
          .singleWhere((item) => item.ruleId == 'SA-PROTECT-PIN_EXPIRED');
      expect(finding.severity, Severity.medium);
      expect(finding.params['date'], '2025-01-01');
    });

    test('a pin set that has not expired yet is not reported', () async {
      final findings = await protectFindings(
        <String, String>{nscPath: pinnedConfig},
        now: DateTime(2027, 1, 1),
      );
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-PIN_EXPIRED')));
    });
  });

  group('VPN detection', () {
    test('absent detection is reported as not detected, at low', () async {
      final findings = await protectFindings(const <String, String>{});
      final finding = findings
          .singleWhere((item) => item.ruleId == 'SA-PROTECT-NO_VPN_DETECTION');
      expect(finding.severity, Severity.low);
      expect(finding.masvs, 'MASVS-RESILIENCE-1');
    });

    test('an interface scan is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'lib/vpn.dart': '''
Future<bool> vpnActive() async {
  final interfaces = await NetworkInterface.list();
  return interfaces.any((interface) => interface.name.startsWith('tun'));
}
''',
      });
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-NO_VPN_DETECTION')));
    });

    test('the Android VPN transport is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'android/app/src/main/kotlin/Vpn.kt': '''
fun onVpn(capabilities: NetworkCapabilities): Boolean =
    capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN)
''',
      });
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-NO_VPN_DETECTION')));
    });
  });

  group('Root and jailbreak detection', () {
    test('absent detection is reported as not detected, at medium', () async {
      final findings = await protectFindings(const <String, String>{});
      final finding = findings
          .singleWhere((item) => item.ruleId == 'SA-PROTECT-NO_ROOT_DETECTION');
      expect(finding.severity, Severity.medium);
      expect(finding.masvs, 'MASVS-RESILIENCE-1');
    });

    test('importing a detection library is not a detection', () async {
      final findings = await protectFindings(<String, String>{
        'lib/root.dart':
            "import 'package:flutter_jailbreak_detection/flutter_jailbreak_detection.dart';\n",
      });
      expect(rulesOf(findings), contains('SA-PROTECT-NO_ROOT_DETECTION'));
    });

    test('calling the detection API is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'lib/root.dart': '''
Future<bool> rooted() async {
  return FlutterJailbreakDetection.jailbroken;
}
''',
      });
      expect(
          rulesOf(findings), isNot(contains('SA-PROTECT-NO_ROOT_DETECTION')));
    });

    test('a hand written artefact check is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'android/app/src/main/kotlin/Root.kt': '''
fun isRooted(): Boolean = File("/system/app/Superuser.apk").exists()
''',
      });
      expect(
          rulesOf(findings), isNot(contains('SA-PROTECT-NO_ROOT_DETECTION')));
    });
  });

  group('Debugger and tamper', () {
    test('absent debugger check is reported, at medium', () async {
      final findings = await protectFindings(const <String, String>{});
      final finding = findings
          .singleWhere((item) => item.ruleId == 'SA-PROTECT-NO_DEBUGGER_CHECK');
      expect(finding.severity, Severity.medium);
      expect(finding.masvs, 'MASVS-RESILIENCE-4');
    });

    test('a debugger check is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'android/app/src/main/kotlin/Debug.kt': '''
fun attached(): Boolean = android.os.Debug.isDebuggerConnected()
''',
      });
      expect(
          rulesOf(findings), isNot(contains('SA-PROTECT-NO_DEBUGGER_CHECK')));
    });

    test('absent integrity attestation is reported, at low', () async {
      final findings = await protectFindings(const <String, String>{});
      final finding = findings
          .singleWhere((item) => item.ruleId == 'SA-PROTECT-NO_INTEGRITY');
      expect(finding.severity, Severity.low);
    });

    test('a Play Integrity call is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'android/app/src/main/kotlin/Integrity.kt': '''
fun token(): Task<IntegrityTokenResponse> = IntegrityManager.create()
''',
      });
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-NO_INTEGRITY')));
    });

    test('an App Attest call is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'ios/Runner/Attest.swift': 'let service = DCAppAttestService.shared\n',
      });
      expect(rulesOf(findings), isNot(contains('SA-PROTECT-NO_INTEGRITY')));
    });
  });

  group('Screen and clipboard', () {
    test('absent screen protection is reported once, at medium', () async {
      final findings = await protectFindings(const <String, String>{});
      final screen = findings
          .where((item) => item.ruleId == 'SA-PROTECT-NO_SCREENSHOT_PROTECTION')
          .toList();
      expect(screen, hasLength(1));
      expect(screen.single.severity, Severity.medium);
    });

    test('FLAG_SECURE alone satisfies the screen rule', () async {
      final findings = await protectFindings(<String, String>{
        'android/app/src/main/kotlin/Screen.kt': '''
window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
''',
      });
      expect(rulesOf(findings),
          isNot(contains('SA-PROTECT-NO_SCREENSHOT_PROTECTION')));
    });

    test('absent screenshot protection is reported, at medium', () async {
      final findings = await protectFindings(const <String, String>{});
      final finding = findings.singleWhere(
          (item) => item.ruleId == 'SA-PROTECT-NO_SCREENSHOT_PROTECTION');
      expect(finding.severity, Severity.medium);
    });

    test('an app switcher cover is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'ios/Runner/AppDelegate.swift': '''
override func applicationWillResignActive(_ application: UIApplication) {
  coverWindow()
}
''',
      });
      expect(rulesOf(findings),
          isNot(contains('SA-PROTECT-NO_SCREENSHOT_PROTECTION')));
    });

    test('absent clipboard handling is reported, at low', () async {
      final findings = await protectFindings(const <String, String>{});
      final finding = findings.singleWhere(
          (item) => item.ruleId == 'SA-PROTECT-NO_CLIPBOARD_PROTECTION');
      expect(finding.severity, Severity.low);
    });

    test('marked sensitive clipboard handling is accepted', () async {
      final findings = await protectFindings(<String, String>{
        'android/app/src/main/kotlin/Clip.kt': '''
val clip = ClipData.newPlainText("value", text)
clip.description.extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
''',
      });
      expect(rulesOf(findings),
          isNot(contains('SA-PROTECT-NO_CLIPBOARD_PROTECTION')));
    });
  });

  group('Scope and honesty', () {
    test(
        'an app with no session, identity or payment gets no hardening lecture',
        () async {
      final dir = createProject(<String, String>{
        'pubspec.yaml': pubspec,
        'lib/main.dart': "void main() => print('hello');\n",
      });
      addTearDown(() => dir.deleteSync(recursive: true));
      final config = Config.parse('offline: true\n');
      final context = ScanContext.create(dir.path,
          config: config, now: DateTime(2026, 12, 25));
      final result =
          await ScanEngine(config: config, checks: <Check>[ProtectionCheck()])
              .scan(context);
      expect(result.findings, isEmpty);
      expect(result.skipped.single.reasonKey, 'skip.noSensitiveFlow');
    });

    test('every absence finding says not detected and names a file', () async {
      final findings = await protectFindings(const <String, String>{});
      expect(findings, isNotEmpty);
      for (final finding in findings) {
        final title = L10n('en').t('${finding.messageKey}.title');
        expect(title, contains('not detected'), reason: finding.ruleId);
        expect(finding.file, isNotNull, reason: finding.ruleId);
        expect(
            finding.masvs,
            anyOf('MASVS-NETWORK-2', 'MASVS-RESILIENCE-1', 'MASVS-RESILIENCE-3',
                'MASVS-RESILIENCE-4'));
      }
    });

    test('the check is in the default registry and the checks list', () async {
      expect(defaultChecks().map((check) => check.id), contains('SA-PROTECT'));
      final out = StringBuffer();
      await SecureAppCli(
              output: out, errorOutput: StringBuffer(), colorEnabled: false)
          .run(<String>['checks']);
      expect(out.toString(), contains('SA-PROTECT'));
    });
  });
}
