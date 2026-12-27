import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

import 'helpers.dart';

const String vulnerablePlist = '''
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleURLTypes</key>
    <array>
        <dict>
            <key>CFBundleURLSchemes</key>
            <array>
                <string>demoapp</string>
            </array>
        </dict>
    </array>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <true/>
        <key>NSExceptionDomains</key>
        <dict>
            <key>api.example.test</key>
            <dict>
                <key>NSExceptionAllowsInsecureHTTPLoads</key>
                <true/>
            </dict>
        </dict>
    </dict>
</dict>
</plist>
''';

const String safePlist = '''
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
    <key>CFBundleDisplayName</key>
    <string>Demo</string>
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <false/>
    </dict>
</dict>
</plist>
''';

void main() {
  test('flags ATS off, exception domains and custom URL schemes', () async {
    final dir = createProject(
        <String, String>{'ios/Runner/Info.plist': vulnerablePlist});
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings = await IosPlistCheck().run(contextFor(dir));
    final rules = findings.map((finding) => finding.ruleId).toSet();
    expect(
        rules,
        containsAll(<String>[
          'SA-IOS-ATS_ARBITRARY_LOADS',
          'SA-IOS-ATS_EXCEPTION',
          'SA-IOS-URL_SCHEME',
        ]));
    expect(
        findings
            .firstWhere((finding) => finding.ruleId == 'SA-IOS-URL_SCHEME')
            .params['scheme'],
        'demoapp');
  });

  test('a safe plist produces no findings', () async {
    final dir =
        createProject(<String, String>{'ios/Runner/Info.plist': safePlist});
    addTearDown(() => dir.deleteSync(recursive: true));
    expect(await IosPlistCheck().run(contextFor(dir)), isEmpty);
  });

  test('flags ATS disabled for web content only', () async {
    final dir = createProject(<String, String>{
      'ios/Runner/Info.plist': '''
<plist version="1.0"><dict><key>NSAppTransportSecurity</key>
<dict><key>NSAllowsArbitraryLoadsInWebContent</key><true/></dict></dict></plist>''',
    });
    addTearDown(() => dir.deleteSync(recursive: true));
    final findings = await IosPlistCheck().run(contextFor(dir));
    expect(findings.single.ruleId, 'SA-IOS-ATS_WEB_CONTENT');
    expect(findings.single.severity, Severity.medium);
  });

  test('a binary plist is ignored rather than misparsed', () async {
    final dir = createProject(
        <String, String>{'ios/Runner/Info.plist': 'bplist00 binary data'});
    addTearDown(() => dir.deleteSync(recursive: true));
    final context = contextFor(dir);
    expect(await IosPlistCheck().run(context), isEmpty);
    expect(context.skipped, isEmpty);
  });
}
