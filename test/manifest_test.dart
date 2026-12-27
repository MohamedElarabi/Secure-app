import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const String vulnerableManifest = '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">
    <application
        android:allowBackup="true"
        android:usesCleartextTraffic="true"
        android:debuggable="true">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name=".DeepLinkActivity" android:exported="true" />
        <service android:name=".SyncService" android:exported="true" android:permission="com.example.SYNC" />
        <receiver android:name=".BootReceiver">
            <intent-filter>
                <action android:name="android.intent.action.BOOT_COMPLETED" />
            </intent-filter>
        </receiver>
    </application>
</manifest>
''';

const String safeManifest = '''
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.demo">
    <application android:allowBackup="false" android:dataExtractionRules="@xml/rules">
        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <activity android:name=".SettingsActivity" android:exported="false" />
        <service android:name=".SyncService" android:exported="false" />
    </application>
</manifest>
''';

void main() {
  test(
      'flags backup, cleartext, debuggable, exported components and implicit export',
      () async {
    final dir = createProject(<String, String>{
      'android/app/src/main/AndroidManifest.xml': vulnerableManifest,
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings = await AndroidManifestCheck().run(contextFor(dir));
    final rules = findings.map((finding) => finding.ruleId).toSet();
    expect(
        rules,
        containsAll(<String>[
          'SA-ANDROID-ALLOW_BACKUP',
          'SA-ANDROID-CLEARTEXT',
          'SA-ANDROID-DEBUGGABLE',
          'SA-ANDROID-EXPORTED',
          'SA-ANDROID-INTENT_FILTER',
        ]));
  });

  test('does not flag a launcher activity as an unpermissioned export',
      () async {
    final dir = createProject(<String, String>{
      'android/app/src/main/AndroidManifest.xml': vulnerableManifest,
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings = await AndroidManifestCheck().run(contextFor(dir));
    final exported = findings
        .where((finding) => finding.ruleId == 'SA-ANDROID-EXPORTED')
        .toList();
    expect(exported, hasLength(1));
    expect(exported.single.params['name'], '.DeepLinkActivity');
  });

  test('an exported component with a permission is accepted', () async {
    final dir = createProject(<String, String>{
      'android/app/src/main/AndroidManifest.xml': vulnerableManifest,
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings = await AndroidManifestCheck().run(contextFor(dir));
    final names = findings.map((finding) => finding.params['name']).toSet();
    expect(names, isNot(contains('.SyncService')));
  });

  test('a safe manifest produces no findings', () async {
    final dir = createProject(<String, String>{
      'android/app/src/main/AndroidManifest.xml': safeManifest,
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    expect(await AndroidManifestCheck().run(contextFor(dir)), isEmpty);
  });

  test('flags cleartext in a network security config', () async {
    final dir = createProject(<String, String>{
      'android/app/src/main/res/xml/network_security_config.xml':
          '<network-security-config><domain-config cleartextTrafficPermitted="true">'
              '<domain>api.example.test</domain></domain-config></network-security-config>',
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings = await AndroidManifestCheck().run(contextFor(dir));
    expect(findings.single.ruleId, 'SA-ANDROID-CLEARTEXT_CONFIG');
    expect(findings.single.severity, Severity.high);
  });

  test('a broken manifest is reported as a skipped check, not a crash',
      () async {
    final dir = createProject(<String, String>{
      'android/app/src/main/AndroidManifest.xml':
          '<manifest><application></manifest>',
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final context = contextFor(dir);
    final findings = await AndroidManifestCheck().run(context);
    expect(findings, isEmpty);
    expect(context.skipped.single.reasonKey, 'skip.parseFailed');
  });

  test('flags a manifest that leaves backup enabled by default', () async {
    final dir = createProject(<String, String>{
      'android/app/src/main/AndroidManifest.xml':
          '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
              '<application android:label="Demo">'
              '<activity android:name=".MainActivity" android:exported="false" />'
              '</application></manifest>',
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings = await AndroidManifestCheck().run(contextFor(dir));
    expect(findings.map((finding) => finding.ruleId),
        contains('SA-ANDROID-BACKUP_RULES'));
  });

  test('finding line numbers point at the offending attribute', () async {
    final dir = createProject(<String, String>{
      'android/app/src/main/AndroidManifest.xml': vulnerableManifest,
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings = await AndroidManifestCheck().run(contextFor(dir));
    final cleartext = findings
        .firstWhere((finding) => finding.ruleId == 'SA-ANDROID-CLEARTEXT');
    expect(cleartext.line, 4);
  });
}
