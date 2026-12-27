import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

const String vulnerableRoot = 'test/fixtures/vulnerable_flutter_app';
const String safeRoot = 'test/fixtures/safe_flutter_app';
const String reactNativeRoot = 'test/fixtures/vulnerable_react_native_app';
const String unprotectedRoot = 'test/fixtures/unprotected_flutter_app';

Future<ScanResult> scanFixture(String root) async {
  // A fixture may ship its own secure_app.yaml (the safe one allows its public
  // pin digests); every fixture is scanned offline.
  final loaded = Config.loadFromDirectory(root);
  final config = Config(
    failOn: loaded.failOn,
    disabledChecks: loaded.disabledChecks,
    mutes: loaded.mutes,
    ignorePaths: loaded.ignorePaths,
    allowlist: loaded.allowlist,
    offline: true,
    reportDir: loaded.reportDir,
    staleAfterMonths: loaded.staleAfterMonths,
    extraDataClasses: loaded.extraDataClasses,
    disabledDataClasses: loaded.disabledDataClasses,
  );
  final context =
      ScanContext.create(root, config: config, now: DateTime(2026, 12, 25, 21));
  return ScanEngine(config: config).scan(context);
}

void main() {
  test('the vulnerable Flutter fixture trips every category the package claims',
      () async {
    final result = await scanFixture(vulnerableRoot);
    final rules = result.findings.map((finding) => finding.ruleId).toSet();

    expect(
        rules,
        containsAll(<String>[
          'SA-SECRET-PRIVATE_KEY',
          'SA-SECRET-AWS_ACCESS_KEY',
          'SA-SECRET-GOOGLE_API_KEY',
          'SA-SECRET-STRIPE_SECRET',
          'SA-SECRET-GITHUB_TOKEN',
          'SA-SECRET-SLACK_TOKEN',
          'SA-SECRET-FIREBASE_SERVER_KEY',
          'SA-SECRET-JWT',
          'SA-SECRET-GENERIC_ASSIGNMENT',
          'SA-SECRET-HIGH_ENTROPY',
          'SA-STORAGE-SHARED_PREFS',
          'SA-STORAGE-USER_DEFAULTS',
          'SA-ANDROID-ALLOW_BACKUP',
          'SA-ANDROID-CLEARTEXT',
          'SA-ANDROID-CLEARTEXT_CONFIG',
          'SA-ANDROID-EXPORTED',
          'SA-ANDROID-INTENT_FILTER',
          'SA-ANDROID-DEBUGGABLE',
          'SA-IOS-ATS_ARBITRARY_LOADS',
          'SA-IOS-ATS_WEB_CONTENT',
          'SA-IOS-ATS_EXCEPTION',
          'SA-IOS-URL_SCHEME',
          'SA-FIREBASE-FIRESTORE_READ',
          'SA-FIREBASE-FIRESTORE_WRITE',
          'SA-FIREBASE-RTDB_READ',
          'SA-FIREBASE-RTDB_WRITE',
          'SA-BUILD-NO_OBFUSCATION',
          'SA-BUILD-DART_DEFINE_SECRET',
          'SA-BUILD-MINIFY_DISABLED',
          'SA-DATA-URL',
          'SA-DATA-LOG',
          'SA-DATA-ANALYTICS',
          'SA-DATA-CLEARTEXT',
          'SA-DATA-CLEARTEXT-ENDPOINT',
          'SA-DATA-LOG_PAYLOAD',
          'SA-DATA-LOCAL_STORAGE',
          'SA-DEPS-NO_OSV_ECOSYSTEM',
          'SA-PROTECT-NO_PINNING',
          'SA-PROTECT-NO_ROOT_DETECTION',
          'SA-PROTECT-NO_DEBUGGER_CHECK',
          'SA-PROTECT-NO_INTEGRITY',
          'SA-PROTECT-NO_SCREENSHOT_PROTECTION',
          'SA-PROTECT-NO_CLIPBOARD_PROTECTION',
          'SA-PROTECT-NO_VPN_DETECTION',
        ]));
  });

  test('the vulnerable Flutter fixture fails the default threshold', () async {
    final result = await scanFixture(vulnerableRoot);
    expect(result.exitCode, 1);
    expect(result.findings.length, greaterThan(40));
    expect(result.countsBySeverity['critical'], greaterThan(0));
  });

  test('the vulnerable Flutter fixture detects the project as Flutter',
      () async {
    final result = await scanFixture(vulnerableRoot);
    expect(result.projectTypeKey, 'project.type.flutter');
  });

  test('every finding names a file and a MASVS id', () async {
    final result = await scanFixture(vulnerableRoot);
    for (final finding in result.findings) {
      expect(finding.file, isNotNull, reason: finding.ruleId);
      expect(finding.messageKey, isNotEmpty);
      expect(finding.masvs, startsWith('MASVS-'));
    }
  });

  test('no finding leaks a full secret into its evidence', () async {
    final result = await scanFixture(vulnerableRoot);
    for (final finding
        in result.findings.where((finding) => finding.checkId == 'SA-SECRET')) {
      expect(finding.evidence, isNot(contains('AKIAZ7Q2XK4M9PLR3TUV')));
      expect(finding.evidence,
          isNot(contains('sk_live_51H8xQ2mK7pLr4TvW8nZc3FdGh0Jk5Mn')));
      expect(finding.evidence, isNot(contains('ghp_R4nd0m')));
    }
  });

  test('the React Native fixture is detected and scanned at file level',
      () async {
    final result = await scanFixture(reactNativeRoot);
    expect(result.projectTypeKey, 'project.type.reactNative');
    final rules = result.findings.map((finding) => finding.ruleId).toSet();
    expect(
        rules,
        containsAll(<String>[
          'SA-STORAGE-ASYNC_STORAGE',
          'SA-DATA-URL',
          'SA-DATA-LOG',
          'SA-DATA-ANALYTICS',
          'SA-ANDROID-ALLOW_BACKUP',
          'SA-ANDROID-CLEARTEXT',
          'SA-ANDROID-EXPORTED',
          'SA-IOS-ATS_ARBITRARY_LOADS',
          'SA-FIREBASE-FIRESTORE_READ',
          'SA-FIREBASE-FIRESTORE_WRITE',
        ]));
  });

  test('the safe fixture is clean', () async {
    final result = await scanFixture(safeRoot);
    expect(result.findings, isEmpty);
    expect(result.exitCode, 0);
    // Offline by design in this test, so the dependency lookup is reported as
    // skipped rather than clean.
    expect(
      result.skipped.map((skip) => skip.checkId).toSet(),
      <String>{'SA-DEPS', 'SA-PIN'},
    );
    // The archive ships without pubspec.lock, so the dependency check reports
    // no lockfile there and offline mode here. Both are skips, never findings.
    expect(result.skipped.every((skip) => skip.reasonKey.startsWith('skip.')),
        isTrue);
    expect(result.checksRun, hasLength(10));
  });

  test('the unprotected fixture reports every missing protection', () async {
    final result = await scanFixture(unprotectedRoot);
    final protect = result.findings
        .where((finding) => finding.checkId == 'SA-PROTECT')
        .toList();
    expect(
        protect.map((finding) => finding.ruleId).toSet(),
        containsAll(<String>[
          'SA-PROTECT-NO_PINNING',
          'SA-PROTECT-NO_ROOT_DETECTION',
          'SA-PROTECT-NO_DEBUGGER_CHECK',
          'SA-PROTECT-NO_INTEGRITY',
          'SA-PROTECT-NO_SCREENSHOT_PROTECTION',
          'SA-PROTECT-NO_CLIPBOARD_PROTECTION',
          'SA-PROTECT-NO_VPN_DETECTION',
        ]));
    for (final finding in protect) {
      expect(finding.severity, ProtectionCheck.severities[finding.ruleId],
          reason: finding.ruleId);
    }
  });

  test('the safe fixture is detected as Flutter too', () async {
    final result = await scanFixture(safeRoot);
    expect(result.projectTypeKey, 'project.type.flutter');
  });
}
