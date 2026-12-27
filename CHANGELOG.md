## 0.3.1

pub.dev points only: no behaviour changed. The score was 130 of 160, and every
deduction was in the package's own presentation rather than in what it does.

- `dart format` over the package, 95 files reformatted, and the 56
  `curly_braces_in_flow_control_structures` lints that the current formatter
  surfaced are fixed. Static analysis: 40/50 to 50/50.
- `xml` from `^6.5.0` to `^7.4.0`, the current major. The XML parsing behind the
  plist, manifest and Firebase checks is unchanged and the suite passes on 7.4.0.
  Up-to-date dependencies: 30/40 to 40/40.
- iOS Swift Package Manager support: the plugin source moved to
  `ios/secure_app/Sources/secure_app/`, `ios/secure_app/Package.swift` was
  added, and the podspec points at the new path, so CocoaPods and SwiftPM build
  the same files. Platform support: 10/20 to 20/20.
- The podspec homepage named an old repository path and its version was stale;
  both now match the package.

The public API, the checks and the reports are unchanged.

## 0.3.0

Log redaction that covers the lines you did not write. `SecureLogger` already
redacted what went through it; this release adds the two channels that leak in
practice, a strict mode that fails a test instead of quietly cleaning up, and
the patterns the redactor was missing.

- `LogGuard` captures stray output. `LogGuard().run(() => runApp(...))` runs the
  app in a zone whose `print` is redacted, and `installDebugPrint()` replaces
  `debugPrint`: redacted in development, silent in a release build.
- `LogGuard(strict: true)` throws `StrictRedactionException` the first time a
  line has to be masked, so a leaked secret fails a test or stops a debug
  session instead of being silently rewritten. A release build never throws.
- `LogGuard.leaks` records every line that was masked and `assertNoLeaks()`
  turns that into one line in a test's tear-down. A leak keeps the redacted
  line, never the original, so a failure message cannot leak it again.
- New patterns: PEM private key blocks (RSA, EC, OpenSSH), international phone
  numbers in the `+` form, and the OpenAI, GitLab, SendGrid, npm, Shopify and
  Stripe publishable and restricted key prefixes. `Redactor.scan()` reports
  which rule matched without returning the value, and `containsSensitive()`
  answers the same question for one line.
- The README states the limits: this covers the app's own logging, not logs
  written inside third-party packages, native code, or isolates and zones the
  app did not start through the guard.
- No API changed and no existing test changed: `Redactor`, `SecureLogger`, the
  scanner and its checks behave as they did in 0.2.0.

## 0.2.0

The guard library can decide, not only detect. A `ThreatPolicy` states, per
threat and per environment, what the app does about it, and `ThreatGuard` runs
the checks and applies the policy.

- Five actions, in order of escalation: `allow`, `log`, `warn`, `restrict`,
  `block`.
- Eight threats: root or jailbreak, hooking, debugger, emulator, VPN,
  screenshot, screen recording, and a tampered app.
- Defaults per environment. Production stops on root, hooking, a debugger and
  tampering, restricts on an emulator and on screen capture, and only warns on
  a VPN. Staging warns or logs and never stops the app. Test, for QA, never
  stops and allows a debugger and an emulator outright. Development allows
  everything.
- `restrictFeature('transfer', when: {Threat.vpn})` keeps the app open and
  takes a named feature offline while that threat is detected and its action is
  restrict or block, so one feature table serves every environment.
- A check that could not answer stays visible in `ThreatDecision.unchecked`
  rather than counting as clean, the same rule the rest of the guard library
  follows.
- `ThreatGuard.watch()` emits a new decision each time the platform reports a
  screenshot.
- The Android plugin declares `ACCESS_NETWORK_STATE`, which VPN detection needed
  and did not have: without it `ConnectivityManager` threw a SecurityException
  into the host app. Every Android call now degrades to "unavailable" instead of
  throwing, the plugin manifest names the root manager packages so the check
  still finds them on Android 11 and later, and VPN detection reports "cannot
  say" below API 23 rather than calling an API that is not there.
- The scanner and its checks are unchanged.

## 0.1.1

The pub.dev description now says what the package is - static scanning, runtime
checks on an emulator, and an in-app guard library, with English and Arabic
reports - the topics name the platforms it covers (flutter, dart, security,
android, ios), and the example app has a VPN check. No behaviour changed.

## 0.1.0

First release. One package with three parts: a static scanner, a runtime tester
that drives an emulator, and a guard library an app can call at run time.
Reports in English and Arabic.

**Scanner** (`secure_app scan`)

- Nine checks: hardcoded secrets, insecure storage, sensitive data in requests
  and logs, the Android manifest, iOS `Info.plist`, dependencies, Firebase rules,
  build hygiene, and app hardening.
- Secrets are found by provider format and by entropy, with noise control: paths,
  URLs, identifiers, resource names and screaming-snake constant names are not
  secrets. A literal that repeats in one file is one finding with the line
  numbers and a count, not one finding per occurrence.
- Dependencies come from OSV.dev and the pub.dev and npm release feeds, with
  `--offline` to skip every network lookup. SDK packages and git or path
  dependencies are not looked up as registry packages.
- Generated build output is never scanned: `.cxx`, `build`, `.dart_tool`,
  `.gradle`, `Pods`, `node_modules`, `.idea`, `*.iml` and the generated
  configuration trees under a build root.
- Hardening (`SA-PROTECT`) matches real APIs, not package names, and prints one
  line per area saying what was detected and what was not. A not-detected line
  points at a screen that handles sensitive fields, or at nothing at all: never
  at an unrelated file.
- `SA-PIN` reads pins from an Android `<pin-set>`, iOS `NSPinnedDomains`, Dart
  literals in every shape and config files, then verifies them against the live
  server. It knows the difference between an SPKI digest and a whole-certificate
  digest and says which one matched, and it never calls a mismatch when the pin
  value only exists at runtime: that is a note with the file, the line and
  `--pin host=PIN` to supply the value. A business PIN is not a certificate pin.
- Notes are separate from problems: the headline counts problems only.
- `secure_app fix` applies what is safe to apply, prints a diff for the rest and
  refuses anything it cannot do exactly.
- Mutes with expiry, `--fail-on`, and exit codes for CI.

**Runtime** (`secure_app runtime`, Android)

- Preflight checks adb, the device, the APK and the package, and refuses to
  touch a physical device unless told to.
- Checks: root reaction, debugger reaction, signature change, screenshot
  protection, pinning under a proxy, and an opt-in frida reaction check.
- Every check cleans up after itself and reports the evidence behind its verdict.
  "No reaction" is never reported as a missing protection.
- `--frida` starts a frida-server you supply, or fetches one with `--download`
  into `~/.secure_app/frida` and reuses it.
- `--proxy-pinning` runs mitmproxy, installs its CA as a user and a system
  certificate, points the device proxy at it, and decides from the traffic:
  decrypted requests mean the injected certificate was accepted, a handshake
  failure means pinning held, no traffic means the test proved nothing.
- Every run prints an Environment section with the device's VPN state, read from
  `ip link show` and `dumpsys connectivity`. It is an environment fact, never a
  finding.

**Guard library**

- `SecureLogger` wraps the shipped `Redactor`: nothing reaches a sink unredacted.
- `DeviceIntegrity` reports the signals that fired, the sources that answered and
  the sources that could not, for root, jailbreak, compromise and VPN. A missing
  answer never reads as clean.
- `ScreenGuard` blocks screenshots where the platform allows it and reports when
  it cannot.
- `Redactor` masks values by key, by pattern and in free text, and is the same
  implementation the scanner uses for its own evidence.

**Reports**

- Console, JSON and HTML, in English and Arabic, from one catalogue with a parity
  test, so a half translated report never ships.
