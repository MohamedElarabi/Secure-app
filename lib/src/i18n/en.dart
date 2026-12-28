/// English message catalogue.
///
/// To add a language, copy this file, translate the values (keep the keys and
/// the `{placeholders}`), and register it in `lib/src/i18n/strings.dart`.
const Map<String, String> enStrings = <String, String>{
  // ---------------------------------------------------------------- check names
  'check.SA-SECRET.title': 'Hardcoded secrets',
  'check.SA-STORAGE.title': 'Insecure token storage',
  'check.SA-ANDROID.title': 'Android manifest',
  'check.SA-IOS.title': 'iOS Info.plist',
  'check.SA-DEPS.title': 'Dependencies',
  'check.SA-FIREBASE.title': 'Firebase rules',
  'check.SA-BUILD.title': 'Build hygiene',
  'check.SA-PROTECT.title': 'App hardening',
  'check.SA-DATA.title': 'Sensitive data in requests and logs',

  // ------------------------------------------------------------------- secrets
  'SECRET.PRIVATE_KEY.title': 'Private key committed in the project',
  'SECRET.PRIVATE_KEY.why':
      'A private key in the repository can be copied by anyone with read access, and it stays in git history after you delete the file. Anything signed or decrypted with this key is no longer trustworthy.',
  'SECRET.PRIVATE_KEY.fix':
      'Remove the key from the repo, revoke it at the provider, and generate a new pair. Keep the private half on the server or in a secret manager; ship only the public key if the app needs one.',

  'SECRET.AWS_ACCESS_KEY.title': 'Hardcoded AWS access key id',
  'SECRET.AWS_ACCESS_KEY.why':
      'Anyone who reads the source or unpacks the built binary can reuse this key id, and it is also in git history and in every fork. With the matching secret it can spend your AWS budget.',
  'SECRET.AWS_ACCESS_KEY.fix':
      'Deactivate the key in IAM, issue a new one, and move AWS calls to a backend. If the app must call AWS directly, use short lived credentials from Cognito Identity Pools, never a long term key.',

  'SECRET.GOOGLE_API_KEY.title': 'Hardcoded Google API key',
  'SECRET.GOOGLE_API_KEY.why':
      'Google API keys are not secret by design, but an unrestricted key found in an app can be used from anywhere and billed to you.',
  'SECRET.GOOGLE_API_KEY.fix':
      'Restrict the key in Google Cloud Console to the Android package name plus SHA-1 and the iOS bundle id, and to only the APIs the app needs. Move server side keys off the client entirely.',

  'SECRET.STRIPE_SECRET.title': 'Hardcoded Stripe secret key',
  'SECRET.STRIPE_SECRET.why':
      'A live Stripe secret key can create charges, read customers and issue refunds. Inside an app it is readable by anyone who unpacks the binary.',
  'SECRET.STRIPE_SECRET.fix':
      'Roll the key in the Stripe dashboard now, and move payment calls to your backend. The app may only hold a publishable key.',

  'SECRET.GITHUB_TOKEN.title': 'Hardcoded GitHub token',
  'SECRET.GITHUB_TOKEN.why':
      'A personal access token in an app or script gives whoever finds it the same access you have: repositories, packages, sometimes CI secrets.',
  'SECRET.GITHUB_TOKEN.fix':
      'Revoke the token on GitHub, create a fine grained replacement, and keep it in CI secrets or a secret manager. Never read it from the app bundle.',

  'SECRET.SLACK_TOKEN.title': 'Hardcoded Slack token',
  'SECRET.SLACK_TOKEN.why':
      'A Slack token lets anyone read your workspace messages and post as the bot. Tokens found in mobile apps are regularly scraped from decompiled APKs.',
  'SECRET.SLACK_TOKEN.fix':
      'Revoke the token in the Slack app settings and keep bot tokens server side only.',

  'SECRET.JWT.title': 'JSON Web Token hardcoded in the project',
  'SECRET.JWT.why':
      'A token in source is a live credential for whoever reads it. If it is long lived it is as bad as a password, and it usually belongs to a real account.',
  'SECRET.JWT.fix':
      'Remove the token, invalidate the session on the server, and read tokens from secure storage at runtime instead.',

  'SECRET.FIREBASE_SERVER_KEY.title': 'Firebase server key in the client',
  'SECRET.FIREBASE_SERVER_KEY.why':
      'A Firebase server key can send push notifications to any device of your users and read some project data. It is not meant to leave the server.',
  'SECRET.FIREBASE_SERVER_KEY.fix':
      'Delete the legacy server key in Firebase console, use HTTP v1 with service account credentials on your backend, and rotate anything that was exposed.',

  'SECRET.GENERIC_ASSIGNMENT.title': 'Secret assigned in code: {name}',
  'SECRET.GENERIC_ASSIGNMENT.why':
      'A value assigned to {name} looks like a credential. If it is real, it ships with the app and cannot be rotated without a new release.',
  'SECRET.GENERIC_ASSIGNMENT.fix':
      'Move the value out of the source, load it from the backend at runtime, and rotate it. If it is a placeholder, make that obvious or delete it.',

  'SECRET.HIGH_ENTROPY.title': 'High entropy string that looks like a key',
  'SECRET.HIGH_ENTROPY.why':
      'A long random looking string ({length} characters) is very likely a key or a token. Strings like this are the most common way credentials leak into a published app.',
  'SECRET.HIGH_ENTROPY.fix':
      'Check what the string is. If it is a credential, move it to the backend or a secret manager and rotate it. If it is harmless test data, add it to allowlist in secure_app.yaml.',

  // ------------------------------------------------------------------- storage
  'STORAGE.SHARED_PREFS_TOKEN.title':
      'Token written to SharedPreferences: {key}',
  'STORAGE.SHARED_PREFS_TOKEN.why':
      'SharedPreferences is an unencrypted XML file in the app sandbox. On a rooted or debuggable device, or through a backup, anyone can read the token and impersonate the user.',
  'STORAGE.SHARED_PREFS_TOKEN.fix':
      'Store tokens with flutter_secure_storage, which uses the Android Keystore and the iOS Keychain. Keep only non sensitive flags in SharedPreferences.',

  'STORAGE.USER_DEFAULTS_TOKEN.title': 'Token written to NSUserDefaults: {key}',
  'STORAGE.USER_DEFAULTS_TOKEN.why':
      'NSUserDefaults is a plain plist inside the app container. It is included in unencrypted backups and readable on a jailbroken device, so the token leaks with it.',
  'STORAGE.USER_DEFAULTS_TOKEN.fix':
      'Store tokens in the Keychain with kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly, for example through flutter_secure_storage or a small native wrapper.',

  'STORAGE.ASYNC_STORAGE_TOKEN.title': 'Token written to AsyncStorage: {key}',
  'STORAGE.ASYNC_STORAGE_TOKEN.why':
      'AsyncStorage keeps its data in an unencrypted sqlite or file store inside the app sandbox. On a rooted or debuggable device, or through a backup, the token is readable.',
  'STORAGE.ASYNC_STORAGE_TOKEN.fix':
      'Use react-native-keychain, expo-secure-store or the platform Keychain and Keystore for tokens. Keep only non sensitive flags in AsyncStorage.',

  // ------------------------------------------------------------------- android
  'ANDROID.ALLOW_BACKUP.title': 'android:allowBackup is {value}',
  'ANDROID.ALLOW_BACKUP.why':
      'With backup enabled the app data, including preferences and databases, can be extracted with adb backup on older Android versions and restored onto another device. That copies tokens and cached personal data off the phone.',
  'ANDROID.ALLOW_BACKUP.fix':
      'Set android:allowBackup="false" in the application tag, or keep backup but add android:dataExtractionRules and android:fullBackupContent files that exclude token and cache paths.',

  'ANDROID.CLEARTEXT.title': 'android:usesCleartextTraffic is true',
  'ANDROID.CLEARTEXT.why':
      'Cleartext traffic is plain HTTP. Anyone on the same Wi-Fi can read and modify requests, including login credentials and tokens.',
  'ANDROID.CLEARTEXT.fix':
      'Remove the attribute or set it to false, serve everything over HTTPS, and add a network security config if a specific internal host still needs cleartext.',

  'ANDROID.CLEARTEXT_CONFIG.title':
      'Network security config permits cleartext traffic',
  'ANDROID.CLEARTEXT_CONFIG.why':
      'A cleartextTrafficPermitted="true" entry re-opens plain HTTP for the listed domains, which defeats the platform default that blocks it.',
  'ANDROID.CLEARTEXT_CONFIG.fix':
      'Remove the cleartextTrafficPermitted entry, or scope it to a debug only config file under src/debug/res/xml.',

  'ANDROID.EXPORTED_NO_PERMISSION.title':
      'Exported {component} without a permission: {name}',
  'ANDROID.EXPORTED_NO_PERMISSION.why':
      'An exported component can be started by any app on the device. Without a permission or an explicit intent check, other apps can drive it with their own data or read what it returns.',
  'ANDROID.EXPORTED_NO_PERMISSION.fix':
      'Set android:exported="false" if nothing outside the app needs it. If it must stay exported, protect it with a signature level android:permission and validate the caller and the intent extras.',

  'ANDROID.INTENT_FILTER_IMPLICIT.title': 'Exported by intent filter: {name}',
  'ANDROID.INTENT_FILTER_IMPLICIT.why':
      'A component with an intent filter is reachable from other apps, and on apps targeting Android 12 or higher exported must be declared explicitly. Leaving it implicit hides the exposure.',
  'ANDROID.INTENT_FILTER_IMPLICIT.fix':
      'Declare android:exported="false" unless another app truly has to reach this component, and add a permission when it does.',

  'ANDROID.DEBUGGABLE.title': 'android:debuggable is true',
  'ANDROID.DEBUGGABLE.why':
      'A debuggable app allows attaching a debugger, reading its memory and running code in its process. That is a direct path to tokens and business logic.',
  'ANDROID.DEBUGGABLE.fix':
      'Remove android:debuggable from the release manifest. Debug builds get it automatically; never merge it into a release variant.',

  'ANDROID.BACKUP_RULES_MISSING.title': 'Backup enabled without backup rules',
  'ANDROID.BACKUP_RULES_MISSING.why':
      'With allowBackup left at its default and no rules file, the whole app data directory is eligible for backup, including tokens and cached user data.',
  'ANDROID.BACKUP_RULES_MISSING.fix':
      'Add android:dataExtractionRules (Android 12+) and android:fullBackupContent with exclude rules for token, cache and database paths, or disable backup.',

  // ----------------------------------------------------------------------- ios
  'IOS.ATS_ARBITRARY_LOADS.title':
      'App Transport Security disabled for all loads',
  'IOS.ATS_ARBITRARY_LOADS.why':
      'NSAllowsArbitraryLoads turns off ATS, so the app will happily talk plain HTTP to any host. Traffic and credentials become readable on the network.',
  'IOS.ATS_ARBITRARY_LOADS.fix':
      'Remove NSAllowsArbitraryLoads. For a host that cannot do TLS yet, add a narrow NSExceptionDomains entry with NSExceptionMinimumTLSVersion instead.',

  'IOS.ATS_WEB_CONTENT.title': 'ATS disabled for web content',
  'IOS.ATS_WEB_CONTENT.why':
      'NSAllowsArbitraryLoadsInWebContent lets WKWebView load plain HTTP pages, so content and cookies travel unencrypted.',
  'IOS.ATS_WEB_CONTENT.fix':
      'Remove the key and serve the web content over HTTPS.',

  'IOS.ATS_EXCEPTION_DOMAIN.title': 'Insecure HTTP allowed for {domain}',
  'IOS.ATS_EXCEPTION_DOMAIN.why':
      'An exception domain with NSExceptionAllowsInsecureHTTPLoads re-enables plain HTTP for that host. Anything sent there, including tokens, is visible on the network.',
  'IOS.ATS_EXCEPTION_DOMAIN.fix':
      'Remove the exception once the host supports TLS. If it is temporary, pin the exact host and document the owner and the removal date.',

  'IOS.URL_SCHEME.title': 'Custom URL scheme registered: {scheme}',
  'IOS.URL_SCHEME.why':
      'Any app on the device can register the same scheme and receive its links, so data passed through it can be intercepted. OAuth callbacks through a custom scheme are the classic case.',
  'IOS.URL_SCHEME.fix':
      'Use Universal Links for anything security relevant. If the scheme stays, validate every parameter, never carry tokens in it, and use PKCE with a claimed https redirect for OAuth.',

  // -------------------------------------------------------------- dependencies
  'DEPS.VULNERABLE.title': '{vulnId} in {package} {version}',
  'DEPS.VULNERABLE.why':
      'This resolved version is listed in OSV.dev as affected by {vulnId}{aliases}. Known vulnerabilities are the cheapest thing for an attacker to try, because the exploit is already public.',
  'DEPS.VULNERABLE.fix':
      'Upgrade {package} to {fixed} or later, run pub get, flutter pub get or your package manager again, and check that the lockfile actually moved.',

  'DEPS.STALE.title': '{package} {version} has no release in {months} months',
  'DEPS.STALE.why':
      'The last published version of {package} was on {lastRelease}. Unmaintained packages stop getting security fixes, and they often hold other packages back from upgrading.',
  'DEPS.STALE.fix':
      'Check whether the package is still maintained, look for an actively maintained alternative, and plan a replacement. If you keep it, watch its issue tracker yourself.',

  'DEPS.NO_OSV_ECOSYSTEM.title':
      '{count} {ecosystem} packages were not checked for CVEs',
  'DEPS.NO_OSV_ECOSYSTEM.why':
      'OSV.dev has no {ecosystem} ecosystem, so these resolved packages could not be matched against advisories. Reporting them as clean would be wrong.',
  'DEPS.NO_OSV_ECOSYSTEM.fix':
      'Track advisories for these packages by hand, for example through GitHub security alerts on the upstream repository, until OSV covers the ecosystem.',

  // ------------------------------------------------------------------ firebase
  'FIREBASE.FIRESTORE_OPEN_READ.title': 'Firestore rule allows public reads',
  'FIREBASE.FIRESTORE_OPEN_READ.why':
      'allow read: if true lets anyone with the project id read the whole collection, without signing in. Project ids are easy to find in the app.',
  'FIREBASE.FIRESTORE_OPEN_READ.fix':
      'Require request.auth and scope the rule to the owner, for example allow read: if request.auth.uid == resource.data.ownerId.',

  'FIREBASE.FIRESTORE_OPEN_WRITE.title': 'Firestore rule allows public writes',
  'FIREBASE.FIRESTORE_OPEN_WRITE.why':
      'allow write: if true lets anyone overwrite or delete documents in that path. This is the rule that turns a small bug into a full data loss or a spam relay.',
  'FIREBASE.FIRESTORE_OPEN_WRITE.fix':
      'Require authentication and validate the incoming data in the rule, then test it with the Firebase emulator before deploying.',

  'FIREBASE.RTDB_OPEN_READ.title': 'Realtime Database rule allows public reads',
  'FIREBASE.RTDB_OPEN_READ.why':
      'A ".read": true rule exposes that node to anyone who knows the database URL, which is inside the app.',
  'FIREBASE.RTDB_OPEN_READ.fix':
      'Set ".read": "auth != null" and narrow it to the user path with auth.uid.',

  'FIREBASE.RTDB_OPEN_WRITE.title':
      'Realtime Database rule allows public writes',
  'FIREBASE.RTDB_OPEN_WRITE.why':
      'A ".write": true rule lets anyone modify or wipe that node. Open database rules are one of the most common real world mobile leaks.',
  'FIREBASE.RTDB_OPEN_WRITE.fix':
      'Require auth in the rule, validate fields with .validate, and deploy with firebase deploy --only database after testing in the emulator.',

  // --------------------------------------------------------------------- build
  'BUILD.NO_OBFUSCATION.title': 'Release build without obfuscation: {command}',
  'BUILD.NO_OBFUSCATION.why':
      'Without --obfuscate and --split-debug-info the Dart code ships with readable class and symbol names, which makes reverse engineering and secret hunting in the binary much easier.',
  'BUILD.NO_OBFUSCATION.fix':
      'Add --obfuscate --split-debug-info=build/symbols to the release build command, and keep the symbol files so you can still read crash reports.',

  'BUILD.DART_DEFINE_SECRET.title': 'Secret passed with --dart-define: {name}',
  'BUILD.DART_DEFINE_SECRET.why':
      'A value passed with --dart-define is compiled into the binary as a constant. It is not secret: anyone with the APK or IPA can read it, and changing it needs a new release.',
  'BUILD.DART_DEFINE_SECRET.fix':
      'Keep only public configuration in --dart-define. Move real secrets to the backend and issue short lived tokens to the app at runtime.',

  'BUILD.MINIFY_DISABLED.title':
      'Release build disables minify or resource shrinking',
  'BUILD.MINIFY_DISABLED.why':
      'With minifyEnabled false the release build keeps readable class and method names, so the decompiled APK is close to the source.',
  'BUILD.MINIFY_DISABLED.fix':
      'Set minifyEnabled true and shrinkResources true in the release build type, and keep the mapping file for crash deobfuscation.',

  // ------------------------------------------------------------ data exposure
  'DATA.SENSITIVE_IN_URL.title':
      '{field} ({class}) in a URL query string or path',
  'DATA.SENSITIVE_IN_URL.why':
      'Values in a URL end up in server access logs, proxy logs, analytics and crash reports, and they survive in browser and CDN caches. A {class} sent this way leaks far beyond the request.',
  'DATA.SENSITIVE_IN_URL.fix':
      'Send it in a request body or an Authorization header over HTTPS. If a third party API forces it into the URL, keep that call on your backend, never in the app.',

  'DATA.SENSITIVE_LOGGED.title': '{field} ({class}) written to a log by {call}',
  'DATA.SENSITIVE_LOGGED.why':
      'Logs written by {call} go to logcat or the device console, where other tooling and other apps on a rooted device can read them. Release builds often keep these calls.',
  'DATA.SENSITIVE_LOGGED.fix':
      'Remove the log or log only a non identifying id. If you need diagnostics, gate it behind kDebugMode or a build flag, and never log bodies, headers or tokens.',

  'DATA.SENSITIVE_ANALYTICS.title':
      '{field} ({class}) sent to analytics or crash reporting via {call}',
  'DATA.SENSITIVE_ANALYTICS.why':
      'Analytics and crash events leave the device and are stored by a third party, often for a long time. User data sent as event parameters is hard to delete later and easy to over-collect.',
  'DATA.SENSITIVE_ANALYTICS.fix':
      'Send a coarse event name and a non identifying id instead. Keep identity and financial fields out of event parameters, user properties and crash breadcrumbs.',

  'DATA.CLEARTEXT_SENSITIVE.title':
      '{field} ({class}) sent to a plain http endpoint: {url}',
  'DATA.CLEARTEXT_SENSITIVE.why':
      'An http:// URL carries its path, query and body in the clear, and the response can be modified on a hostile network. Sending a {class} there exposes it to anyone on the path.',
  'DATA.CLEARTEXT_SENSITIVE.fix':
      'Switch the endpoint to https:// and confirm the host has a valid certificate. If the host cannot do TLS, do not send identity or payment data to it.',

  'DATA.CLEARTEXT_ENDPOINT.title': 'Plain http endpoint in code: {url}',
  'DATA.CLEARTEXT_ENDPOINT.why':
      'An http:// URL carries its path, query and body in the clear. Even without a sensitive field on the same line, plain HTTP is where intercepted traffic starts.',
  'DATA.CLEARTEXT_ENDPOINT.fix':
      'Use https:// for every endpoint, and add a network security config or ATS exception only for a host you control that genuinely cannot do TLS.',

  'DATA.LOGGING_PAYLOAD.title': 'Request or response payload logged via {call}',
  'DATA.LOGGING_PAYLOAD.why':
      'A log line in {call} writes headers, a body or a whole response. Those carry auth tokens and user data into logcat or the device console, where other tooling and other apps on a rooted device can read them.',
  'DATA.LOGGING_PAYLOAD.fix':
      'Log a status code and a request id instead of the payload. If you need the body while debugging, gate it behind kDebugMode and never ship it.',
  'DATA.SENSITIVE_LOCAL_STORAGE.title':
      '{field} ({class}) stored unencrypted with {store}',
  'DATA.SENSITIVE_LOCAL_STORAGE.why':
      '{store} writes to a file in the app sandbox that is not encrypted. On a rooted or debuggable device, or through a backup, a {class} stored there is readable by someone else.',
  'DATA.SENSITIVE_LOCAL_STORAGE.fix':
      'Keep identity and payment data out of {store}. Use flutter_secure_storage (Keychain and Keystore) for anything that must persist, and store the minimum you need.',

  'data.class.national_id': 'national id',
  'data.class.phone_number': 'phone number',
  'data.class.email': 'email address',
  'data.class.user_id': 'user id',
  'data.class.device_id': 'device id',
  'data.class.imei': 'IMEI',
  'data.class.card_pan': 'card number',
  'data.class.cvv': 'CVV',
  'data.class.iban': 'IBAN',
  'data.class.account_number': 'account number',
  'data.class.amount': 'transfer amount',
  'data.class.transaction_ref': 'transaction reference',
  'data.class.wallet_balance': 'wallet balance',
  'data.class.otp': 'OTP',
  'data.class.pin': 'PIN',
  'data.class.password': 'password',
  'data.class.token': 'token or session id',
  'data.class.custom': 'custom field',

  // ------------------------------------------------------------------ protect
  'PROTECT.NO_PINNING.title': 'Certificate pinning not detected',
  'PROTECT.NO_PINNING.why':
      'The app carries a session, identity or payment flow, but no pinning was found: no pin set in the Android network security config, no pinned domains in ATS, no pinning package, no trust evaluation in code. Pinning is what stops a proxy with a trusted root from reading the traffic. A static scan sees only the files in this project, so this means not detected, not proven absent.',
  'PROTECT.NO_PINNING.fix':
      'Pin the leaf or intermediate certificate together with a backup pin, ship the pins inside the app, and plan the rotation before the certificate expires.',

  'PROTECT.PINNING_DISABLED.title':
      'Certificate pinning configured but effectively disabled',
  'PROTECT.PINNING_DISABLED.why':
      'A pinning setup exists and this code path accepts every certificate ({call}). That reads as protection in review and verifies nothing: any proxy can present its own certificate and be trusted. A static scan reports the pattern it sees; confirm it by hand.',
  'PROTECT.PINNING_DISABLED.fix':
      'Remove the accept-all callback. Let the handshake fail when a pin does not match, and log the failure instead of continuing.',

  'PROTECT.NO_BACKUP_PIN.title': 'Pin set has {count} pin(s) and no backup',
  'PROTECT.NO_BACKUP_PIN.why':
      'A pin set with a single pin is a single point of failure: when that certificate is rotated, or the issuing chain changes, every installed app stops connecting. Not detected here means no second pin in the pin set.',
  'PROTECT.NO_BACKUP_PIN.fix':
      'Add a backup pin for the next certificate or for the issuing CA, and test the app against both before you rotate.',

  'PROTECT.PIN_EXPIRED.title': 'Pin set expired on {date}',
  'PROTECT.PIN_EXPIRED.why':
      'The pin set carries an expiration date of {date}, which has passed. Android stops enforcing the pins after that date, so the protection is no longer active. A static scan compares the date in the file with today; it does not check which build the store shipped.',
  'PROTECT.PIN_EXPIRED.fix':
      'Ship a build with a new pin set and a new expiration date before the old one lapses.',

  'PROTECT.NO_ROOT_DETECTION.title': 'Root or jailbreak detection not detected',
  'PROTECT.NO_ROOT_DETECTION.why':
      'No root or jailbreak detection was found: no detection package, no known root artefact check, no hand written check. A rooted device can read the app sandbox and hook its code. A static scan sees only the project files, so this means not detected, not proven absent.',
  'PROTECT.NO_ROOT_DETECTION.fix':
      'Add a detection library, react to a positive result (refuse to start, wipe the session, or degrade), and treat detection as a speed bump rather than a wall.',

  'PROTECT.NO_DEBUGGER_CHECK.title': 'Debugger attach check not detected',
  'PROTECT.NO_DEBUGGER_CHECK.why':
      'Nothing reads TracerPid, isDebuggerConnected or an equivalent, so an attached debugger can read memory and step through the code that handles the session. A static scan sees only the project files: not detected is not proven absent.',
  'PROTECT.NO_DEBUGGER_CHECK.fix':
      'Check for an attached debugger at startup and when the app resumes, and stop the sensitive flow when one is present.',

  'PROTECT.NO_INTEGRITY.title': 'App integrity attestation not detected',
  'PROTECT.NO_INTEGRITY.why':
      'No Play Integrity or App Attest call was found, so the backend cannot tell a genuine install from a repackaged one. A static scan sees only the project files: not detected is not proven absent.',
  'PROTECT.NO_INTEGRITY.fix':
      'Request an integrity token on the sensitive calls and verify it on the server. Treat a failed or missing token as untrusted.',

  'PROTECT.NO_SCREENSHOT_PROTECTION.title':
      'Screenshot and app switcher protection not detected',
  'PROTECT.NO_SCREENSHOT_PROTECTION.why':
      'No FLAG_SECURE, no isCaptured handling and no screenshot observer was found. Without them the OS allows screenshots and screen recording of the app, and the app switcher snapshot is written to disk and can be read later. A static scan sees only the project files: not detected is not proven absent.',
  'PROTECT.NO_SCREENSHOT_PROTECTION.fix':
      'Set FLAG_SECURE on the windows that show account, card or identity data (FLAG_SECURE on Android, isCaptured or a screenshot observer on iOS), and cover the window in applicationWillResignActive and remove the cover on return.',

  'PROTECT.NO_VPN_DETECTION.title': 'VPN detection not detected',
  'PROTECT.NO_VPN_DETECTION.why':
      'No VPN check was found: nothing scans the network interfaces, asks the platform whether the active connection is a VPN transport, or calls a detection library. An app that moves money or identity is worth running over a hostile network, and a proxy or VPN in front of it is how traffic gets read. A static scan sees only the project files: not detected is not proven absent.',
  'PROTECT.NO_VPN_DETECTION.fix':
      'Ask the platform whether the current connection is a VPN (TRANSPORT_VPN on Android, CFNetworkCopySystemProxySettings or NEVPNManager on iOS) and treat a VPN on a sensitive flow as a reason to step up authentication or refuse.',

  'PROTECT.NO_CLIPBOARD_PROTECTION.title': 'Clipboard handling not detected',
  'PROTECT.NO_CLIPBOARD_PROTECTION.why':
      'No clipboard handling was found. A value copied from a sensitive field stays readable to other apps on the device and in the clipboard history. A static scan sees only the project files: not detected is not proven absent.',
  'PROTECT.NO_CLIPBOARD_PROTECTION.fix':
      'Mark copied values as sensitive (EXTRA_IS_SENSITIVE on Android, a short expirationDate on iOS) and clear the clipboard after a short delay.',

  'skip.noSensitiveFlow':
      'No session, identity or payment flow was found, so there is nothing to harden',

  // ------------------------------------------------------------------- skipped
  'skip.checkFailed': 'The check failed and was skipped: {error}',
  'skip.parseFailed': 'Could not parse {file}: {error}',
  'skip.offline': 'Skipped because --offline is set',
  'skip.noLockfile': 'No supported lockfile or build file was found',
  'skip.osvUnreachable': 'OSV.dev could not be reached',
  'skip.checkDisabled': 'Disabled in secure_app.yaml',

  'MUTE.EXPIRED.title': 'Mute for {rule} expired on {until}',
  'MUTE.EXPIRED.why':
      'The mute you added for {rule} has passed its date, so the finding is reported again. That is intended, but it means the fix is still outstanding.',
  'MUTE.EXPIRED.fix':
      'Fix the finding, or extend the mute in secure_app.yaml with a new date and a reason.',

  // ------------------------------------------------------------------------ ui
  'ui.severity.critical': 'CRITICAL',
  'ui.severity.high': 'HIGH',
  'ui.severity.medium': 'MEDIUM',
  'ui.severity.low': 'LOW',
  'ui.severity.info': 'INFO',
  'ui.table.severity': 'SEVERITY',
  'ui.table.check': 'CHECK',
  'ui.table.masvs': 'MASVS',
  'ui.table.location': 'LOCATION',
  'ui.table.message': 'FINDING',
  'ui.summary.title': 'Summary',
  'ui.summary.total': 'Findings',
  'ui.summary.muted': 'Muted',
  'ui.summary.skipped': 'Skipped checks',
  'ui.summary.checksRun': 'Checks run',
  'ui.summary.failOn': 'Fail on',
  'ui.summary.result': 'Result',
  'ui.summary.passed': 'PASS',
  'ui.summary.failed': 'FAIL',
  'ui.summary.clean':
      'No findings. Nothing at or above the configured severity.',
  'ui.report.title': 'Secure App security report',
  'ui.report.subtitle':
      'Static analysis of a mobile project, mapped to OWASP MASVS',
  'ui.report.generated': 'Generated',
  'ui.report.root': 'Project',
  'ui.report.language': 'Language',
  'ui.report.findings': 'Findings',
  'ui.report.noFindings': 'No findings at or above the configured severity.',
  'ui.report.protection': 'App hardening (SA-PROTECT)',
  'ui.protect.detected': 'detected',
  'ui.protect.notDetected': 'not detected',
  'check.SA-PIN.title': 'Certificate pin check',
  'PROTECT.AREA.pinning.live': 'pinning live',

  'PIN.NOT_CHECKED.title': 'Pins could not be checked against the live server',
  'PIN.NOT_CHECKED.why':
      'Pinning is used here, but the pin value is not a literal the scan can read: it comes from a runtime configuration object, a remote config or a secret store. Guessing would be worse than saying so, so this is reported as not checked rather than clean.',
  'PIN.NOT_CHECKED.fix':
      'Pass the pin the build actually uses with --pin host=PIN[,PIN] (SPKI or whole-certificate SHA-256, base64 or hex), or move the value into a static config file the scan can read.',

  'PIN.MISMATCH.title': 'A pinned certificate does not match the live server',
  'PIN.MISMATCH.why':
      'The scan opened a TLS connection to the pinned host and compared every configured pin against the SHA-256 of each certificate\'s SubjectPublicKeyInfo. Nothing matched. Every user of this build gets a connection error from that host. The usual cause is a stale pin: the certificate was rotated and the pin was not. A pin written for an intermediate certificate also mismatches when the server starts sending a different chain.',
  'PIN.MISMATCH.fix':
      'Recompute the pins from the current chain (SHA-256 of the SubjectPublicKeyInfo, not of the whole certificate), ship a backup pin for the next key, and set an expiration on the pin-set so a stale pin fails open rather than closed.',

  'PROTECT.AREA.pinning': 'pinning',
  'PROTECT.AREA.root': 'root',
  'PROTECT.AREA.debugger': 'debugger',
  'PROTECT.AREA.integrity': 'integrity',
  'PROTECT.AREA.screen': 'screen',
  'PROTECT.AREA.clipboard': 'clipboard',
  'PROTECT.AREA.vpn': 'vpn',
  'ui.report.notesTitle': 'Notes (not problems)',
  'ui.summary.notes': 'Notes',
  'ui.report.mutedTitle': 'Muted findings',
  'ui.report.skippedTitle': 'Skipped checks',
  'ui.report.why': 'Why it matters',
  'ui.report.fix': 'How to fix it',
  'ui.report.evidence': 'Evidence',
  'ui.report.location': 'Location',
  'ui.report.reference': 'Reference',
  'ui.report.masvs': 'MASVS',
  'ui.report.check': 'Check',
  'ui.report.rule': 'Rule',
  'ui.report.footer':
      'Generated by secure_app, a static scanner. It does not replace a penetration test and it does not observe real traffic.',
  'ui.report.until': 'Muted until',
  'ui.report.reason': 'Reason',
  'ui.report.checksList': 'Checks that ran',
  'ui.cli.starting': 'Scanning',
  'ui.cli.wrote': 'Wrote',
  'ui.cli.configCreated': 'Created config file',
  'ui.cli.configExists': 'Config file already exists, use --force to overwrite',
  'ui.cli.usage': 'Usage',
  'ui.cli.unknownCommand': 'Unknown command',
  'ui.cli.noChecks': 'No checks selected',
  'ui.cli.helpHint': 'Run secure_app --help for usage.',
  'ui.cli.error': 'Error',
  'ui.cli.offline': 'Offline mode: no network lookups (OSV, pub.dev, npm).',
  'ui.cli.langHint': 'Report language',
  'ui.cli.failOnHint':
      'Lowest severity that makes the command exit 1 (none disables)',
  'ui.cli.formatHint': 'Output format',
  'ui.cli.outputHint':
      'Write the report to this path (directory for --format all)',
  'ui.cli.configHint': 'Config file (default: secure_app.yaml in the project)',
  'ui.cli.offlineHint': 'Skip all network lookups',
  'ui.cli.noColorHint': 'Disable ANSI colors',
  'ui.cli.pathHint': 'Project directory (default: current directory)',
  'ui.cli.commandScan': 'Scan a project and report findings',
  'ui.cli.commandFix': 'Apply safe fixes and print guidance for the rest',
  'ui.cli.commandRuntime':
      'Drive a device through the runtime checks (Android)',
  'ui.cli.commandInit': 'Write a secure_app.yaml config file with defaults',
  'ui.cli.commandChecks': 'List the checks, their rules and MASVS mapping',
  'ui.checks.title': 'Checks',
  'ui.checks.rules': 'Rules',
  'ui.checks.none': 'None',
  'project.type.flutter': 'Flutter',
  'project.type.reactNative': 'React Native',
  'project.type.unknown': 'Unknown',
  'skip.unsupportedType': 'Not applicable to a {type} project',
  'ui.report.projectType': 'Project type',
  'ui.cli.projectType': 'Detected project type',
  'ui.cli.typeHint':
      'Force the project type (flutter, react-native, kmp, android, ios)',
  'ui.cli.typeUnknown':
      'Could not detect the project type; pass --type to be explicit',

  // ------------------------------------------------------------------ runtime
  'ui.rt.environment': 'Environment',
  'ui.rt.environmentNote':
      'Facts about the device, not verdicts about the app: nothing here counts as a finding.',
  'ui.rt.title': 'Runtime check for',
  'ui.rt.device': 'Device',
  'ui.rt.emulator': 'emulator',
  'ui.rt.physical': 'physical device',
  'ui.rt.apk': 'APK',
  'ui.rt.component': 'Launch component',
  'ui.rt.preflightFailed': 'Preflight failed, nothing was run',
  'ui.rt.dryRun': 'Dry run: no device was touched and no command was executed.',
  'ui.rt.dryRunNote':
      'The command plan below is what a real run would issue, in order.',
  'ui.rt.checkOnly':
      'Preflight OK. Nothing was run because --check was passed.',
  'ui.rt.evidence': 'Evidence',
  'ui.rt.plan': 'Command plan',
  'ui.rt.summary': 'Verdicts',
  'ui.rt.heldBack': 'A protection did not hold',
  'ui.rt.noFinding': 'Every protection held or could not be concluded',
  'ui.rt.honesty':
      'A no-reaction verdict is not proof of a missing protection: the app may not have reached the sensitive screen.',

  'rt.check.root-reaction': 'Root reaction',
  'rt.check.debugger-reaction': 'Debugger reaction',
  'rt.check.signature-change': 'Signature change',
  'rt.check.screenshot-protection': 'Screenshot protection',
  'rt.check.proxy-pinning': 'Pinning under a proxy',
  'rt.check.frida-reaction': 'Frida reaction',

  'rt.verdict.reacted': 'reacted',
  'rt.verdict.no-reaction': 'no reaction',
  'rt.verdict.inconclusive': 'inconclusive',
  'rt.verdict.skipped': 'skipped',

  'rt.note.detectionLogged':
      'The app logged a detection signal and the process did not survive it.',
  'rt.note.crashed':
      'The app crashed after the action. A crash is a reaction, and a blunt one.',
  'rt.note.exited':
      'The app exited without logging a detection. It did not stay up, which is a reaction, but the report will not claim it detected anything.',
  'rt.note.noReaction':
      'The app kept running with no detection signal. That is not proof of a missing protection: the app may not have reached the sensitive screen that checks for {action}.',
  'rt.note.launchFailed':
      'The app could not be launched, so nothing was tested.',
  'rt.note.rootPhysical':
      'Root reaction needs a rooted device, and this tool never roots a physical phone. Use a rootable emulator image.',
  'rt.note.notRooted':
      'The device is not rooted: adb root was refused and no su binary was found. Root the AVD, or use a Google APIs image with root access.',
  'rt.note.notRunning':
      'The app is not running after launch, so the debugger could not be attached.',
  'rt.note.notDebuggable':
      'The app has no debuggable process in adb jdwp, so a debugger cannot attach. A release build is not debuggable, which makes this check inconclusive rather than passed.',
  'rt.note.jdwpForwardFailed':
      'adb forward to the JDWP port failed, so the debugger never attached.',
  'rt.note.noApk': 'There is no APK to resign.',
  'rt.note.keytoolMissing':
      'keytool did not run. It ships with the JDK that comes with Android Studio.',
  'rt.note.apksignerMissing':
      'apksigner did not run. Install the Android SDK build-tools and put them on PATH.',
  'rt.note.installFailed':
      'The resigned APK could not be installed, so the app was never launched.',
  'rt.note.screencapFailed':
      'screencap returned nothing usable, so the frame could not be judged.',
  'rt.note.imageUnreadable':
      'The capture is not a PNG this tool can read, so it will not guess whether the frame was blanked.',
  'rt.note.frameBlanked':
      'The frame is blank: the app is very likely holding FLAG_SECURE or an equivalent.',
  'rt.note.frameCaptured':
      'The frame was captured with content in it ({percent}% of sampled pixels lit), so nothing is blanking the screen.',
  'rt.note.optIn': 'Not requested: pass {flag} to run it.',
  'rt.note.physicalRefused':
      'Refused: this check resigns and reinstalls the app, and the device is not an emulator. Pass --allow-device if you really mean it.',
  'rt.note.fridaPhysical':
      'Refused: frida needs a rooted device, and this is not an emulator. Pass --allow-device if you really mean it.',
  'rt.note.fridaDownloadFailed':
      'The frida-server download did not work: {reason}',
  'rt.note.fridaMissing':
      'No frida-server binary was found. Pass --frida-server <path>, put frida-server on PATH, or add --download to fetch the {abi} build from github.com/frida/frida/releases into {cache} (cached and reused after that). Nothing is downloaded without --download.',
  'rt.note.fridaPushFailed':
      'frida-server could not be pushed to the device, so nothing was attached.',
  'rt.note.fridaNotListening':
      'frida-server started but never listened on its port, so no session could be attached.',
  'rt.note.fridaNoSession':
      'The app kept running, but no frida session was attached (the frida CLI is not installed), so this says nothing about whether it notices instrumentation.',
  'rt.note.fridaError':
      'The frida check threw an error. Whatever it started was cleaned up; the verdict is inconclusive.',
  'rt.note.proxyStartFailed':
      'mitmdump did not start, so no traffic could be intercepted.',
  'rt.note.proxyAccepted':
      'The proxy decrypted {count} request(s) from the app to {hosts}. The app accepted the injected certificate, so pinning is not enforced on those requests.',
  'rt.note.proxyNoTraffic':
      'The app made no request the proxy saw in {seconds}s, so this proves nothing either way.',
  'rt.note.proxyError':
      'The proxy check threw an error. Everything it installed was removed; the verdict is inconclusive.',
  'rt.note.noMitmproxy':
      'mitmproxy is not on PATH, so the pinning answer stays static only. Install mitmproxy and run with --proxy-pinning to test it at runtime.',
  'rt.note.proxyNotSet':
      'The device proxy could not be set, so no traffic was intercepted.',
  'rt.note.tlsRejected':
      'The app rejected the intercepted connection, which is what pinning looks like at runtime.',

  // ---------------------------------------------------------------------- fix
  'ui.fix.title': 'Fix plan for',
  'ui.fix.modeDryRun':
      'Mode: dry run. Nothing is written. Pass --apply to write these changes.',
  'ui.fix.modeApply': 'Mode: apply. Auto-fixable changes are written to disk.',
  'ui.fix.safetyClean':
      'Safety: git working tree is clean ({root}), so every change can be reviewed with git diff.',
  'ui.fix.safetyNotRepo':
      'Safety: not a git repository, so the dirty tree check could not run. Writes are still atomic.',
  'ui.fix.safetyNoGit':
      'Safety: git is not available here, so the dirty tree check could not run. Writes are still atomic.',
  'ui.fix.safetyDirty':
      'Refusing to run: the git working tree has {count} changed path(s): {paths}',
  'ui.fix.safetyDirtySummary':
      'Safety: the git working tree has {count} changed path(s): {paths}. The run continues because --force was passed.',
  'ui.fix.safetyDirtyHint':
      'Commit or stash them, or pass --force if you really want to mix these changes with uncommitted work.',
  'ui.fix.sectionAuto': 'AUTO-FIXED',
  'ui.fix.sectionAutoNote':
      'Deterministic and low risk. Written atomically, and only to files that parse.',
  'ui.fix.sectionPatch': 'PATCH AVAILABLE, NOT APPLIED',
  'ui.fix.sectionPatchNote':
      'The exact edit is shown below, but applying it is a decision: it can break a real endpoint or a build.',
  'ui.fix.sectionManual': 'MANUAL, NOT TOUCHED',
  'ui.fix.sectionManualNote':
      'No file is changed. Each line says why this one needs a human.',
  'ui.fix.sectionRotate': 'ROTATE THE CREDENTIAL',
  'ui.fix.rotateNote':
      'Ignoring a credential file does not undo the leak: the credential is already in git history and in every clone.',
  'ui.fix.rotateLine':
      'revoke it at the provider, issue a new one, and purge it from history if the repo was ever shared',
  'ui.fix.sectionSkipped': 'FILES LEFT UNTOUCHED',
  'ui.fix.sectionDiff': 'DIFF',
  'ui.fix.sectionDiffNote': 'These changes are written by --apply.',
  'ui.fix.sectionPatchDiff': 'PATCH NOT APPLIED',
  'ui.fix.sectionPatchDiffNote':
      'Shown as a patch only. Nothing below was written, and --apply will not write it.',
  'ui.fix.autoCount': 'Auto-fixed',
  'ui.fix.patchCount': 'Patch available',
  'ui.fix.manualCount': 'Manual',
  'ui.fix.filesChanged': 'Files changed',
  'ui.fix.wrote': 'Wrote',
  'ui.fix.nothing': 'nothing',
  'ui.fix.dryRunNote':
      'Dry run: nothing was written. Run the same command with --apply to write these changes.',
  'ui.fix.nothingToFix':
      'Nothing to fix: the scan reported no findings for this selection.',
  'ui.fix.onlyRule': 'Only rule',
  'ui.fix.onlyCategory': 'Only check',
  'ui.fix.cleanSecondRun':
      'Nothing to do: the fixes from the previous run are already in place.',
  'ui.fix.usage':
      'Usage: secure_app fix [path] [--dry-run | --apply] [--only RULE] [--category CHECK] [--force]',

  'fix.edit.allowBackupOff': 'android:allowBackup "true" -> "false"',
  'fix.edit.allowBackupAdded':
      'android:allowBackup="false" added to the application tag',
  'fix.edit.cleartextOff': 'android:usesCleartextTraffic "true" -> "false"',
  'fix.edit.debuggableRemoved': 'android:debuggable removed',
  'fix.edit.cleartextBaseConfig':
      'cleartextTrafficPermitted "true" -> "false" in the base config',
  'fix.edit.gradleReleaseOn':
      'minify and shrink turned on in the release build type',
  'fix.edit.obfuscateFlags':
      '--obfuscate --split-debug-info=build/symbols added to the release build command',
  'fix.edit.gitignoreCredential': '{file} added to .gitignore',
  'fix.edit.dependencyBump': '{package} {from} -> {to}',
  'fix.edit.cleartextEndpoint': '{from} -> {to}',

  'fix.reason.secret':
      'rotate the secret and move it to config first: rewriting it in place would break the app and hide the leak',
  'fix.reason.dependency':
      'upgrading a package is a decision with breakage risk',
  'fix.reason.dependencyUnchecked':
      'this ecosystem is not covered by OSV.dev, so its advisories have to be tracked by hand',
  'fix.reason.firebase': 'the correct rule depends on your data model',
  'fix.reason.ios':
      'ATS and URL scheme changes can break real traffic and deep links',
  'fix.reason.data':
      'needs a decision about behaviour: what is logged, sent and stored',
  'fix.reason.storage': 'moving a token to secure storage changes app code',
  'fix.reason.androidBehaviour':
      'needs a decision about who may call this component',
  'fix.reason.exportedComponent':
      'exporting a component is a decision about who may reach it; changing it changes app behaviour',
  'fix.reason.dartDefine':
      'the value is compiled into the binary and is not secret: move it to the backend, rotate it, and pass only public config',
  'fix.reason.buildScript':
      'the build command is not in a place this tool can edit safely',
  'fix.reason.protection':
      'hardening needs code: a static scan can only report what it does not see',
  'fix.reason.unknown': 'no automatic fix is defined for this rule',
  'fix.reason.unparsable':
      'the file did not parse, so it was left untouched: {error}',
  'fix.reason.editInvalid':
      'the edit would not parse, so the file was left untouched: {error}',
  'fix.reason.noApplicationTag':
      'no application tag was found, so the file was left untouched',
  'fix.reason.editDidNotApply':
      'the change did not apply to what is on disk; set {attribute} by hand',
  'fix.reason.cleartextNamedDomain':
      'cleartext is allowed for named domains, not all domains, and a host that only speaks http would break',
  'fix.reason.noReleaseBlock': 'the setting is not inside a release build type',
  'fix.reason.noBuildCommand':
      'no flutter build command on that line; add --obfuscate --split-debug-info=build/symbols to: {command}',
  'fix.reason.credentialAlreadyIgnored':
      '{file} is already ignored, but the credential itself still has to be rotated',
  'fix.reason.dependencyPatch':
      'patch available: {package} to {version} in {file}',
  'fix.reason.dependencyNoFixedVersion':
      'no fixed version is published for {package}',
  'fix.reason.dependencyNoPin':
      '{package} is not pinned to an exact version, so there is no single line to patch',
  'fix.reason.cleartextPatch': 'patch available: {url}',
  'fix.note.nothingToFix': 'the scan reported no findings',
  // Dependency scan (secure_app deps).
  'deps.header': '{vulns} problems in {packages} packages',
  'deps.label.problem': 'Problem',
  'deps.label.impact': 'What it means',
  'deps.label.severity': 'Severity',
  'deps.label.fix': 'Fix',
  'deps.label.reference': 'Reference',
  'deps.clean.line': 'no advisories',
  'deps.unreachable.all':
      'OSV could not be reached, so this is not a verdict on the packages.',
  'deps.unreachable.line':
      'OSV could not be asked, so it is not counted as clean',
  'deps.severity.withScore': '{band} {score}',
  'deps.severity.bandOnly': '{band} (no CVSS score published)',
  'deps.fix.upgrade': 'upgrade {package} to {version}',
  'deps.fix.none': 'no fixed version named, read the advisory',
  'deps.verdict.none': 'nothing known against {packages} packages.',
  'deps.verdict.critical':
      '{count} critical advisories: do not ship this build.',
  'deps.verdict.high': '{count} high advisories: fix them before release.',
  'deps.verdict.medium':
      'nothing high, {count} medium advisories to fix when you can.',
  'deps.verdict.unknown':
      'nothing could be checked, so treat this as unknown, not clean.',
  'deps.report.heading': 'Dependencies report',
  'deps.report.project': 'Project',
  'deps.report.generated': 'Generated',
  'deps.report.lockfile': 'Lockfile',
  'deps.report.packages': 'packages',
  'deps.report.vulnerablePackages': 'with advisories',
  'deps.report.high': 'high or critical',
  'deps.report.unreachable': 'not checked',
  'deps.report.findings': 'Advisories',
  'deps.report.clean': 'No known advisories against the resolved packages.',
  'deps.report.cleanPackages': 'Clean packages',
  'deps.report.footer':
      'Built by secure_app from OSV.dev data. Known advisories only: no finding here is proof that a package is safe.',
  'deps.cli.dryrun': 'would change to (dry run, nothing written):',
  'deps.cli.applied': 'changed, kept, and the tests passed.',
  'deps.cli.reverted.tests': 'the tests failed, so everything was put back:',
  'deps.cli.reverted.resolve':
      'the new constraint would not resolve, so everything was put back:',
  'deps.cli.transitive':
      'not named in pubspec.yaml: it comes in through another package, so upgrade that one.',
  'deps.cli.major': 'this is a major upgrade, which can break an API.',
  'deps.cli.written': 'reports written:',
  'deps.cli.nofix': 'nothing to fix.',
  'deps.class.injection.problem':
      '{package} {version} lets a value an attacker controls reach a request it builds, so a line break or a separator inside that value is read as part of the request.',
  'deps.class.injection.impact':
      'Whoever can influence that value can add headers of their own or split the request, which is the known road to a stolen session token or password.',
  'deps.class.xss.problem':
      '{package} {version} puts a value it did not escape into the page it renders.',
  'deps.class.xss.impact':
      'Script planted in that value runs inside your page with whatever the user can do there.',
  'deps.class.exposure.problem':
      '{package} {version} returns or writes data it should keep back, and the caller cannot tell.',
  'deps.class.exposure.impact':
      'Whatever is behind that data, a token, another user record or a path, ends up where someone can read it.',
  'deps.class.tls.problem':
      '{package} {version} accepts a TLS connection without properly checking the certificate that proves the server is who it says.',
  'deps.class.tls.impact':
      'Anyone able to sit between the app and the server can present their own certificate and read or change everything, passwords included.',
  'deps.class.path.problem':
      '{package} {version} builds a file path from a value it does not check, so .. in that value walks out of the folder it meant to read.',
  'deps.class.path.impact':
      'A file outside that folder gets read or written: a config, a key, another app\'s data.',
  'deps.class.auth.problem':
      '{package} {version} can be made to skip the check that the caller is who they claim.',
  'deps.class.auth.impact':
      'A request that should have been refused is accepted, so one user can act as another or as nobody.',
  'deps.class.authz.problem':
      '{package} {version} lets a caller reach something they are not allowed to reach.',
  'deps.class.authz.impact':
      'Another user\'s data, or an admin action, becomes available to anyone who asks the right way.',
  'deps.class.dos.problem':
      '{package} {version} can be made to spend far more work than the input deserves.',
  'deps.class.dos.impact':
      'One crafted request keeps the app busy, and it stops answering everyone else.',
  'deps.class.deserialization.problem':
      '{package} {version} turns incoming data into objects without checking what it is.',
  'deps.class.deserialization.impact':
      'Whoever controls that data chooses which objects get built, which can end in running their code.',
  'deps.class.credentials.problem':
      '{package} {version} ships or exposes a credential where anyone can read it.',
  'deps.class.credentials.impact':
      'The key is in the app bundle or the source, so it is not secret: whoever has the app has the key.',
  'deps.class.ssrf.problem':
      '{package} {version} fetches a URL the caller chooses.',
  'deps.class.ssrf.impact':
      'The attacker points it at an internal address and uses your app to reach what the network hides.',
  'deps.class.prototype.problem':
      '{package} {version} merges incoming keys into an object without refusing the special ones.',
  'deps.class.prototype.impact':
      'An attacker changes behaviour for every object in the process, not only their own data.',
  'deps.class.redirect.problem':
      '{package} {version} follows a redirect to an address it never checked.',
  'deps.class.redirect.impact':
      'The user lands on a site the attacker picked, and any token in the URL goes with them.',
  'deps.class.xxe.problem':
      '{package} {version} parses XML with external entities allowed.',
  'deps.class.xxe.impact':
      'A crafted document makes the parser read a local file or call an internal address.',
  'deps.class.memory.problem':
      '{package} {version} can read or write past the memory it meant to use.',
  'deps.class.memory.impact':
      'At best the app crashes; at worst the attacker controls what runs next.',
  'deps.class.validation.problem':
      '{package} {version} trusts input it should have checked.',
  'deps.class.validation.impact':
      'Whatever the check was meant to stop, a wrong format, an oversized value or a wrong type, gets through.',
  'deps.class.other.problem':
      '{package} {version} has a published advisory: {summary}',
  'deps.class.other.impact':
      'The advisory describes the reachable case; read it before deciding this one can wait.',
  'deps.cli.nolock':
      'no pubspec.lock here, so there is nothing resolved to check.',
  'ui.cli.commandDeps':
      'Dependency advisories from OSV, explained, with the fix named',
  'deps.report.subtitle':
      'Advisories OSV knows about in the packages this project resolved. Counted on their own, not added to the findings above.',
  'deps.header.zero': 'no problems found',
  'deps.header.one': 'one problem in one package',
  'deps.verdict.none.one': 'nothing known against this package.',
  'deps.verdict.high.one': 'one high advisory: fix it before release.',
  'deps.verdict.critical.one': 'one critical advisory: do not ship this build.',
  'deps.verdict.medium.one':
      'nothing high, one medium advisory to fix when you can.',
  'deps.class.signature.problem':
      '{package} {version} accepts a signature or an integrity check it should have rejected, or does not verify one at all.',
  'deps.class.signature.impact':
      'Anyone who can mint their own token or payload can pass it off as one your app issued, which is a forged login or a forged response.',
  'deps.header.onePackage': '{vulns} problems in one package',
};
