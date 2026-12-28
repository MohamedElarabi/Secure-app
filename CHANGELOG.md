## 0.4.1

A screen that covers itself and asks for an unlock, tapjacking protection on
Android, and one iOS fix behind them.

- `GuardedScreen` and `GuardedScreenController`: wrap a screen and it locks when
  the app goes inactive, hidden or paused, covers itself with an opaque surface
  before the app switcher takes its snapshot, and asks the app to unlock when it
  comes back. A refused or failing unlock leaves it covered, and `onError`
  reports the failure instead of hiding it.
- The child stays in the tree, so a half-filled form survives the lock, and its
  input and semantics are switched off underneath the cover: nothing is tapped
  through a locked screen.
- `unlockOnResume` for a screen with nothing private, `cover:` to replace the
  opaque cover, and `lock()` / `unlock()` on the controller for a session
  timeout or an idle timer.
- It works with or without the platform flag. `SecureScreen`, `ScreenGuard` and
  `ScreenProtection` are unchanged, and the gate is pure Dart on top of them.
- iOS: the cover is opaque the instant the app resigns active instead of fading
  in over 100ms. The switcher snapshots immediately, so a cover still fading in
  was a snapshot of the content with a tint over it. The fade out on resume
  stays, and with the gate the Dart cover is already underneath it.
- Tapjacking on Android: the touch filter is set on the Flutter view with
  `setFilterTouchesWhenObscured(true)` and cleared with
  `setFilterTouchesWhenObscured(false)`, so the platform drops touches that land
  while another app's window is over ours. The window callback reports
  `FLAG_WINDOW_IS_OBSCURED` and `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` on the
  `secure_app/guard/obscured` event channel. The flag belongs to one touch, so
  the cover clears on the next touch that is not obscured, and a window that is
  not touched again clears itself after 4 seconds.
- `android.view.View` exposes the getter as `getFilterTouchesWhenObscured`, so
  the Kotlin property is `filterTouchesWhenObscured`. The first cut of this
  release used `isFilterTouchesWhenObscured`, which does not exist, and did not
  compile; that is fixed here in the same version.
- Developer options and USB debugging on Android: the plugin reads
  `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` and `Settings.Global.ADB_ENABLED`
  and reports `developer-options` and `usb-debugging` as separate signals in the
  device integrity result. `DeviceIntegrityResult.usbDebugging` and
  `.developerOptions` read them without walking the list, and neither sets
  `compromised`: a development phone is not a compromised phone.
- Both map to the new `Threat.developer`, so the policy acts on them with no new
  plumbing. Production and staging log them, test and development allow them, and
  `withAction` / `restrictFeature` are enough to make an app stricter.
- iOS has no equivalent switch and none is invented: the README says the debugger
  and jailbreak signals are the honest analogue.
- `GuardedScreen` covers the screen and refuses input while another window is
  over the app, and uncovers itself when it goes. `isObscured` and `isCovered`
  on the controller are there for a banner of the app's own, `obscured:` feeds
  the gate from `ScreenGuard.onObscured` or a stream of the app's, and
  `obscuredCover:` replaces the cover used for this case.
- iOS: no equivalent signal exists, so none is invented. The README says what
  iOS does and does not cover.
- The demo app shows the case: when another window is drawn over it the screen
  goes opaque and says "Another app is drawn over this screen / Input is blocked
  until it goes away", and taps stop landing.
- Not added: web and Windows. The README says what each one would need.

## 0.4.0

`secure_app deps`: what the resolved packages are known to be vulnerable to,
explained, with the fix named and, on request, applied.

- Reads `pubspec.lock`, asks OSV.dev about every hosted package at its resolved
  version, and batches the query. A batch that fails is reported against the
  packages in it instead of losing every other answer, and a package OSV could
  not be reached for is never counted as clean.
- Every finding reads in the same order in both languages: the problem, what it
  means for the app, the severity with its CVSS v3 base score, the fix as a
  version, and the advisory id last. The score is computed from the advisory's
  CVSS vector rather than copied from a summary.
- The explanation is built from the vulnerability class (the advisory's CWE)
  with one plain sentence per class in English and in Arabic, so a CRLF
  injection and a header injection both read as what an attacker actually gets.
  An advisory with an unknown class falls back to its own summary, shortened.
- `dependencies-report.en.html`, `dependencies-report.ar.html` (standalone,
  right to left for Arabic) and `dependencies-report.json` with its own
  `schemaVersion` and `kind`, so CI can read the dependency result alone.
- The full scan report carries a Dependencies section with its own count; its
  advisories never add to the scan's finding totals.
- `--fix` rewrites the constraint, runs `pub get`, then the project's tests.
  Passing tests keep the change and print the diff; failing tests put
  `pubspec.yaml` and `pubspec.lock` back and print what failed. A major bump is
  named before it is applied, and a transitive package is reported instead of
  edited.
- Headline counts read correctly at every number: "no problems found" at zero,
  "one problem in one package" at one, and a package count that stays singular
  when two advisories land in the same package. The closing verdict does the
  same, in both languages.
- CWE-347 and its neighbours (improper verification of a signature or an
  integrity check) have their own class instead of borrowing the TLS one, so a
  forged JWT is described as a forged token and not as a certificate problem.
  CWE-798 (hard-coded credentials) moved from the authentication class to the
  credentials class, where the wording already fitted, and a duplicate CWE-190
  entry was removed.
- `xml` is now `>=6.5.0 <8.0.0`: a current SDK resolves 7.4.0, which is what
  pub.dev's analysis runs, and Dart 3.7.2 still resolves 6.5.0, so publishing
  from an older SDK keeps working.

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
