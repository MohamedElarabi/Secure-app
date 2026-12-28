# secure_app

One package, two halves, for **Flutter** and **React Native**:

- **The scanner**: `secure_app scan`, `secure_app fix`, `secure_app runtime` and
  `secure_app checks`. Static analysis mapped to
  [OWASP MASVS](https://mas.owasp.org/MASVS/), safe auto-fixes with a diff, a
  device driven runtime pass, and English or Arabic reports.
- **The in-app guard library**: `package:secure_app/guard.dart`, with a
  redacting logger, a log guard that also covers stray `print` and `debugPrint`
  output, device integrity checks, screen protection (whole app or one screen at
  a time), and a threat response policy that decides what the app does about what
  it found.

```console
$ flutter pub add --dev secure_app
$ dart run secure_app scan .
```

Both live in one package: it carries Kotlin and Swift for the guard library, so
it depends on the Flutter SDK.

The demo app that shows every feature on screen is in the same repository:
[`demo/`](https://github.com/MohamedElarabi/Secure-app/tree/main/demo). It runs
the logger, the dio interceptor, the guard file, device integrity, the VPN check
and the screen guard, and it is the fastest way to see what this package does.

---

## Install

### As a scanner in a project

The package depends on Flutter, so it is resolved by `flutter pub get`, not by
`dart pub get`, and it cannot be installed with `dart pub global activate`. From
the root of the project you want to scan:

```bash
flutter pub add --dev secure_app
flutter pub get
dart run secure_app scan .
```

`flutter pub add` runs `flutter pub get` for you, which is what writes the
package config the Dart VM needs. After that, **`dart run secure_app` works
normally**: the CLI entry point imports no Flutter and no `dart:ui`, so it runs
on the plain Dart VM. The order matters only once per project:

| Command | Works? | Why |
| --- | --- | --- |
| `flutter pub add --dev secure_app` | yes | resolves the Flutter SDK dependency |
| `dart run secure_app scan .` | yes, after the step above | the CLI is pure Dart; the package config already exists |
| `dart pub get` | no | it does not know the `sdk: flutter` dependency |
| `dart pub global activate secure_app` | no | the same reason: a Flutter plugin is not a plain Dart package |

If `dart run` ever complains about the package config, run `flutter pub get`
once in that project and try again. That is the whole failure mode of this
design, and it is a one-time step per project.

### As a library in your app

```yaml
dependencies:
  secure_app: ^0.4.1
```

Then `import 'package:secure_app/guard.dart';`. The plugin registers itself on
Android and iOS; there is no manual registration step.

## Usage

```console
dart run secure_app scan [path]      # scan a project (default: current directory)
dart run secure_app deps [path]      # known vulnerabilities in the resolved packages
dart run secure_app deps [path] --fix # upgrade them, run the tests, keep or revert
dart run secure_app fix [path] --dry-run       # diff the safe fixes, write nothing
dart run secure_app fix [path] --apply        # write the safe fixes
dart run secure_app runtime [path] [options]  # drive an Android device through the runtime checks
dart run secure_app init [--path DIR]         # write a secure_app.yaml config file
dart run secure_app checks [--lang ar]        # list checks, rules and MASVS mapping
dart run secure_app --help
dart run secure_app --version
```

`dart run secure_app .` is the same as `dart run secure_app scan .`.

| Option | Default | What it does |
| --- | --- | --- |
| `--format, -f` | `console` | `console`, `json`, `html` or `all` (writes both files) |
| `--output, -o` | see below | Report path. A directory when `--format all` |
| `--lang, -l` | system locale, else `en` | `en` or `ar` |
| `--fail-on` | from config (`high`) | Lowest severity that exits 1. `none` never fails |
| `--config, -c` | `secure_app.yaml` in the project | Config file to use |
| `--type` | detected | Force `flutter` or `react-native` |
| `--offline` | off | Skip every network lookup (OSV, pub.dev, npm) |
| `--no-color` | off | Disable ANSI colors (also honors `NO_COLOR`) |
| `--quiet, -q` | off | Only print the verdict |

Report paths: `console` prints to stdout, `json` prints to stdout unless
`--output` is given, `html` writes to `<project>/secure_app_report/secure_app_report.html`,
and `all` writes `secure_app_report.html` plus `secure_app_report.json` into the
report directory.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | No finding at or above `fail_on` |
| `1` | At least one finding at or above `fail_on` |
| `2` | Usage error: bad flag, missing directory, unreadable config |

## Dependency vulnerabilities

`secure_app deps` answers one question: what are the packages this project
actually resolved known to be vulnerable to, and what do I do about it. It reads
`pubspec.lock`, asks [OSV.dev](https://osv.dev) about every hosted package at the
exact resolved version, and explains each answer in the language you asked for.

```console
$ dart run secure_app deps . --lang ar
secure_app 0.4.1 · deps

2 مشاكل في 1 باكدج

✗ dio 4.0.4
  المشكلة: dio 4.0.4 بيسمح لقيمة جاية من برّه إنها تدخل جوه الطلب اللي بيبنيه...
  يعني إيه: اللي يقدر يتحكم في القيمة دي يقدر يضيف هيدرز من عنده أو يقسم الطلب...
  الخطورة: عالية 7.5
  الحل: رقّي dio لـ5.0.0
  المرجع: GHSA-9324-jv53-9cc8 (CVE-2021-31402)

✓ path 1.9.1 — مفيش عليها حاجة

فيه 1 ثغرة عالية، بتتصلح قبل الـrelease.
```

Every finding reads in the same order, in both languages: what the flaw is, what
it means for the app, the severity with its CVSS score, the fix as a version,
and the advisory id last. The id is a lookup key, not an explanation.

The explanation comes from the vulnerability class (the advisory's CWE), not
from translating the English summary: a CRLF injection and a header injection
share one plain sentence each about what an attacker gets. When an advisory
names a class this table does not know, the report falls back to the advisory's
own summary, shortened, and says so.

| Option | Default | What it does |
| --- | --- | --- |
| `--format, -f` | `all` | `console`, `json`, `html`, or `all` |
| `--output, -o` | the project | Where the report files go |
| `--fail-on` | `high` | Exit 1 at or above this severity. `none` never fails |
| `--fix` | off | Upgrade the affected packages and keep the change only if the tests pass |
| `--dry-run` | off | With `--fix`: show the diff, write nothing |
| `--lang, -l` | system locale, else `en` | `en` or `ar` |

### Reports

`deps` writes its own files, separate from the scan report:

- `dependencies-report.en.html` and `dependencies-report.ar.html`: standalone,
  no external assets, right to left for Arabic.
- `dependencies-report.json`: its own `schemaVersion` (`1`) and `kind`
  (`dependencies`), so a CI job can read it without knowing the scan schema.

The full `scan` report also carries a Dependencies section. It has its own
count and never adds to the scan's finding totals: a vulnerable package is not a
finding in your code.

### `--fix`

`--fix` does what the report says, and proves it:

1. Rewrites the constraint in `pubspec.yaml` to `^<fixed version>`.
2. Runs `pub get`.
3. Runs the project's tests.
4. If they pass, keeps the change and prints the diff. If they fail, puts
   `pubspec.yaml` and `pubspec.lock` back exactly as they were and prints the
   lines that failed.

A major version bump is reported as such before it is applied, because it can
break an API. A package that is not named in `pubspec.yaml` is transitive: the
report says so and nothing is edited, because the package that pulls it in is
the one to upgrade.

### What it does not do

It knows published advisories, and only those. A package with nothing against it
is "no known advisories", never "safe". A package OSV could not be reached for
is listed as not checked and is never counted as clean, and if the network fails
entirely the report says the result is not a verdict at all.


## Fixing what can be fixed safely

`secure_app fix` runs the same scan, then splits the findings into three piles:
what a tool can change without judgement, what it can only show you as a patch,
and what needs a person. It never rewrites a secret, a rule or a network
setting that a human has to decide about.

```console
$ secure_app fix . --dry-run     # print the unified diff, write nothing (default)
$ secure_app fix . --apply       # write the auto-fixable changes
$ secure_app fix . --apply --only SA-ANDROID-ALLOW_BACKUP
$ secure_app fix . --apply --category SA-ANDROID
```

| Option | What it does |
| --- | --- |
| `--dry-run` | Print the diff of every change it would make and write nothing. This is the default |
| `--apply` | Write the auto-fixable changes, one atomic write per file |
| `--only RULE` | Narrow to one rule id, e.g. `SA-ANDROID-CLEARTEXT` |
| `--category CHECK` | Narrow to one check id, e.g. `SA-ANDROID` |
| `--force` | Run `--apply` even when the git working tree is dirty |
| `--config, --type, --offline, --lang, --no-color` | Same meaning as for `scan` |

### What is auto-fixed

These are deterministic, low risk, and a wrong result is easy to see in the
diff. Every one of them is a change to configuration, never to application
logic.

| Rule | Change |
| --- | --- |
| `SA-ANDROID-ALLOW_BACKUP` | `android:allowBackup="true"` becomes `"false"` |
| `SA-ANDROID-BACKUP_RULES` | adds `android:allowBackup="false"` to the `application` tag when the attribute is missing |
| `SA-ANDROID-CLEARTEXT` | `android:usesCleartextTraffic="true"` becomes `"false"` |
| `SA-ANDROID-DEBUGGABLE` | removes `android:debuggable` |
| `SA-ANDROID-CLEARTEXT_CONFIG` | `cleartextTrafficPermitted="true"` becomes `"false"` in a `<base-config>`, which is the all-domains case |
| `SA-BUILD-MINIFY_DISABLED` | `minifyEnabled false` and `shrinkResources false` become `true` inside a `release` block |
| `SA-BUILD-NO_OBFUSCATION` | adds `--obfuscate --split-debug-info=build/symbols` to a `flutter build` command in a script or CI file |
| `SA-SECRET-*` in a credential-shaped file | adds the file to `.gitignore` (service account JSON, keystore, p12, token JSON, `.pem`) |

A credential file gets one extra line in the output, and it is the important
one: adding it to `.gitignore` stops the next commit, it does not undo the
leak. The credential is already in git history and in every clone, so it has to
be rotated at the provider.

### What is patch-only

The tool can compute the exact edit, and does not make it, because applying it
is a decision with a real chance of breaking something:

| Rule | Patch it prints |
| --- | --- |
| `SA-DATA-CLEARTEXT-ENDPOINT`, `SA-DATA-CLEARTEXT` | `http://host/...` becomes `https://host/...`, which breaks any host that does not serve TLS |
| `SA-DEPS-VULNERABLE` | bumps a pinned version in `pubspec.yaml` or `package.json`, which can break the build |

A patch-only change appears in the dry-run diff under its own heading, marked
as not applied. `--apply` never writes one.

### What stays manual

These are not touched, and the output says why on every line:

| What | Why it stays manual |
| --- | --- |
| Hardcoded secrets in source | They have to be rotated and moved to config first. Rewriting the value in place would break the app and hide the leak |
| Dependency CVEs and stale packages | Upgrading a package is a decision with breakage risk; where a version is pinned, a patch is printed instead |
| Firebase rules | The correct rule depends on your data model |
| Sensitive data in logs, URLs and analytics | Needs a decision about behaviour, and often about what the product is allowed to collect |
| Insecure token storage | Moving a token to secure storage changes app code and its call sites |
| Exported components and intent filters | Changing who may call a component changes app behaviour |
| iOS ATS and URL schemes | Changing them can break real traffic and deep links |
| A cleartext exception for a named domain | The host may only speak http; turning the exception off breaks it |
| Secrets passed with `--dart-define` | The value is compiled into the binary; it has to move to the backend and be rotated |

### The safety model

- **Dirty tree check.** `--apply` refuses to run when `git status --porcelain`
  is not empty, so the fix is always a reviewable diff of its own. `--force`
  overrides it. A project that is not in a git repository gets a clear warning
  instead of a silent pass.
- **No parse, no touch.** An XML file is parsed before it is edited and parsed
  again after; if either parse fails the file is left exactly as it was and the
  run says so. A Gradle file is only edited when the setting can be located
  inside a `release` block by brace matching.
- **Atomic writes.** Each changed file is written to a temporary file in the
  same directory, flushed, and renamed over the original, so a crash leaves
  either the old file or the new one. File permissions are preserved.
- **Idempotent.** Every fix removes the finding that caused it, so a second run
  plans nothing and writes nothing. That is a test, not a claim.
- **The config still applies.** `disabled_checks`, `mute` and `ignore_paths`
  are honoured, because the plan is built from the scan result rather than from
  a separate rule list: a muted finding is never fixed.

Exit codes for `fix`: `0` nothing left for a human, `1` the run completed and
manual or patch-only items remain, `2` usage error, `3` refused because the
working tree is dirty, `4` a write failed.

Real output on the vulnerable fixture is checked in:
[`docs/fix-dry-run.txt`](doc/fix-dry-run.txt),
[`docs/fix-apply.txt`](doc/fix-apply.txt) and
[`docs/fix-refusal.txt`](doc/fix-refusal.txt).

## Project types

v0.3 supports **Flutter** and **React Native**, and nothing else. There is no
Kotlin Multiplatform and no pure native Android or iOS project support, so a
native project scanned with this tool will report an unknown type and only the
file level checks will run.

| Check | Flutter | React Native | Depth |
| --- | --- | --- | --- |
| `SA-SECRET` hardcoded secrets | yes | yes | All source, config and asset files |
| `SA-STORAGE` insecure token storage | yes | yes | Dart `SharedPreferences`, `NSUserDefaults`, Kotlin/Java `SharedPreferences`, `AsyncStorage` |
| `SA-DATA` sensitive data in requests and logs | yes | yes | Dart, JS/TS, Kotlin, Java, Swift, Obj-C source |
| `SA-ANDROID` Android manifest | yes | yes | `AndroidManifest.xml`, network security config |
| `SA-IOS` Info.plist | yes | yes | XML `Info.plist` |
| `SA-DEPS` dependencies | yes (`pubspec.lock`) | yes (`package-lock.json`, `yarn.lock`) | OSV.dev advisories, 24 month staleness |
| `SA-FIREBASE` Firebase rules | yes | yes | `*.rules`, `database.rules.json` |
| `SA-BUILD` build hygiene | yes | Android part only | Flutter build flags, `--dart-define`, `minifyEnabled` |
| `SA-PROTECT` app hardening | yes | yes | Pinning, root, debugger, integrity, screen and clipboard protection |

Dart source is analysed in depth only for Flutter projects. On a React Native
project the Dart specific rules are simply not triggered, because there is no
Dart source to read.

The detected type and the evidence for it are printed with every scan, and
`--type` overrides detection:

```console
$ secure_app scan .
Detected project type: Flutter (pubspec.yaml with a Flutter dependency)
```

## Configuration

`secure_app init` writes this file with comments. Every key is optional.

```yaml
version: 1

# Lowest severity that makes the command exit 1: critical, high, medium, low,
# info, or none.
fail_on: high

# Turn a whole check off, by check id.
disabled_checks: []
#  - SA-BUILD

# Silence one rule until a date. It reports again the day after `until`, and
# the report tells you the mute expired.
mute: []
#  - rule: SA-ANDROID-ALLOW_BACKUP
#    path: android/app/src/main/AndroidManifest.xml
#    until: 2026-06-30
#    reason: "JIRA-412"

# Paths skipped by every check, on top of the defaults below. Globs: * inside a
# segment, ** across segments.
# Always skipped, with no configuration: .git, .dart_tool, .gradle, .idea,
# .vscode, .cxx, .kotlin, CMakeFiles, build, coverage, node_modules, Pods,
# DerivedData, .next, vendor, ephemeral, .plugin_symlinks, .fvm, ios/build,
# and generated configuration trees (Debug, Release, Profile, RelWithDebInfo)
# when they sit under a build root. *.iml files are never read.
ignore_paths:
  - test/**
  - example/**

# Exact strings never reported as secrets.
allowlist: []

# Same as --offline.
offline: false

# A dependency with no release for this many months is reported as stale.
stale_after_months: 24

report:
  dir: secure_app_report

# Your own sensitive field names, matched against identifiers.
data_classes:
  add: []
#    - id: customer_ref
#      category: identity
#      names: [customer_ref, customerRef, cust_ref]
#      regex: 'CUST-[0-9]{8}'
  disable: []
#    - amount
```

## Languages

Every check ships a title, a "why it matters" and a fix, in English and Arabic.
`--lang ar` switches the console and JSON output; the HTML report always contains
both languages with a toggle in the header, and Arabic blocks render
right to left (`dir="rtl"`, `lang="ar"`).

Code identifiers, flag names, file paths and MASVS ids stay in English inside the
Arabic text, because that is how developers search for them.

### Adding a third language

1. Copy `lib/src/i18n/en.dart` to `lib/src/i18n/<code>.dart` and translate the
   values. Keep the keys and the `{placeholders}` exactly as they are; a test
   fails if a placeholder is missing or renamed.
2. Register the map in `lib/src/i18n/strings.dart`:

   ```dart
   static const Map<String, Map<String, String>> catalogs = {
     'en': enStrings,
     'ar': arStrings,
     'fr': frStrings,   // add this line
   };
   static const List<String> supportedLanguages = <String>['en', 'ar', 'fr'];
   ```

3. Add the language to the `--lang` list in `lib/src/cli/runner.dart` and to the
   toggle buttons in `lib/src/reporters/html_reporter.dart`.
4. Run `dart test test/i18n_test.dart`. It checks key parity, empty strings and
   placeholder parity across every catalogue.

Missing keys fall back to English and then to the key itself, so a partial
translation never breaks a report.

## Checks

Severity shown is the default. Rules that depend on the data class or on the
advisory use a range.

### `SA-SECRET` hardcoded secrets

| Rule | Severity | MASVS | What it looks for |
| --- | --- | --- | --- |
| `SA-SECRET-PRIVATE_KEY` | critical | MASVS-STORAGE-1 | `-----BEGIN … PRIVATE KEY-----` blocks |
| `SA-SECRET-AWS_ACCESS_KEY` | critical | MASVS-STORAGE-1 | `AKIA`/`ASIA` access key ids |
| `SA-SECRET-STRIPE_SECRET` | critical | MASVS-STORAGE-1 | `sk_live_…` |
| `SA-SECRET-GITHUB_TOKEN` | critical | MASVS-STORAGE-1 | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` tokens |
| `SA-SECRET-SLACK_TOKEN` | critical | MASVS-STORAGE-1 | `xox[abprs]-…` |
| `SA-SECRET-FIREBASE_SERVER_KEY` | critical | MASVS-STORAGE-1 | legacy `AAAA…:APA91b…` server keys |
| `SA-SECRET-GOOGLE_API_KEY` | high | MASVS-CODE-4 | `AIza…` keys |
| `SA-SECRET-JWT` | high | MASVS-STORAGE-1 | three part JWTs |
| `SA-SECRET-GENERIC_ASSIGNMENT` | high | MASVS-STORAGE-1 | `apiKey = "…"`, `dbPassword: "…"` and similar |
| `SA-SECRET-HIGH_ENTROPY` | medium | MASVS-STORAGE-1 | base64 or hex shaped strings with 24+ characters and 4.3+ bits of entropy per character |

Secrets are masked in the report (`AKIA********3TUV`), never printed in full.
Placeholders (`your_key`, `EXAMPLE`, `changeme`), URLs, paths, hex hashes and
`allowlist` entries are ignored. Lockfiles, `package.json`,
`google-services.json` and `GoogleService-Info.plist` are not scanned for
secrets; those files are public by design or full of hashes.

### `SA-STORAGE` insecure token storage

| Rule | Severity | MASVS | What it looks for |
| --- | --- | --- | --- |
| `SA-STORAGE-SHARED_PREFS` | high | MASVS-STORAGE-1 | `SharedPreferences.setString`/`putString` with a token, password or key name |
| `SA-STORAGE-USER_DEFAULTS` | high | MASVS-STORAGE-1 | `UserDefaults.set(…, forKey:)` with the same |
| `SA-STORAGE-ASYNC_STORAGE` | high | MASVS-STORAGE-1 | `AsyncStorage.setItem` with the same |

### `SA-DATA` sensitive data in requests and logs

The check works from data classes: identity (national id, phone, email, user id,
device id, IMEI), financial (card number, CVV, IBAN, account number, transfer
amount, transaction reference, wallet balance) and credential (OTP, PIN,
password, token). Each occurrence is reported at the sink it flows into.

| Rule | Severity | MASVS | Sink |
| --- | --- | --- | --- |
| `SA-DATA-URL` | high | MASVS-NETWORK-1 | URL query string or path segment |
| `SA-DATA-LOG` | high, medium for identity | MASVS-STORAGE-2 | `print`, `debugPrint`, `developer.log`, `NSLog`, `console.log`, `Log.d`, `Timber.d` |
| `SA-DATA-LOG_PAYLOAD` | medium | MASVS-STORAGE-2 | logging headers, bodies or whole responses in a file that does HTTP |
| `SA-DATA-ANALYTICS` | high, medium for identity | MASVS-PRIVACY-1 | `logEvent`, `setUserProperty`, `recordError`, `captureMessage`, `addBreadcrumb` and similar |
| `SA-DATA-CLEARTEXT` | high | MASVS-NETWORK-1 | a sensitive field or auth header next to a plain `http://` endpoint |
| `SA-DATA-CLEARTEXT_ENDPOINT` | medium | MASVS-NETWORK-1 | any plain `http://` endpoint |
| `SA-DATA-LOCAL_STORAGE` | high | MASVS-STORAGE-1 | identity or financial data written to `SharedPreferences`, `NSUserDefaults`, `AsyncStorage` or a file |

Card numbers are only reported as a *value* when they pass the Luhn check, so
order ids and timestamps do not show up. Credentials in local storage are left to
`SA-STORAGE` so the same line is not reported twice.

This is a **code level** check. It does not watch real traffic, and it cannot see
values built at runtime. Use a proxy or the runtime phase for that.

**Your own field names.** Every fintech names these fields differently, so the
list is configurable:

```yaml
data_classes:
  add:
    - id: customer_ref
      category: identity
      names: [customer_ref, customerRef, cust_ref]
      regex: 'CUST-[0-9]{8}'          # optional: also match this pattern in the text
      value_regex: 'CUST-[0-9]{8}'    # optional: match the value itself
  disable:
    - amount
```

Matching is on the identifier with separators removed, so `card_number`,
`cardNumber` and `card-number` all hit the same class.

### `SA-ANDROID` Android manifest

| Rule | Severity | MASVS | What it looks for |
| --- | --- | --- | --- |
| `SA-ANDROID-ALLOW_BACKUP` | medium | MASVS-STORAGE-2 | `android:allowBackup="true"` |
| `SA-ANDROID-BACKUP_RULES` | medium | MASVS-STORAGE-2 | no `allowBackup`, no `dataExtractionRules`, no `fullBackupContent` |
| `SA-ANDROID-CLEARTEXT` | high | MASVS-NETWORK-1 | `android:usesCleartextTraffic="true"` |
| `SA-ANDROID-CLEARTEXT_CONFIG` | high | MASVS-NETWORK-1 | `cleartextTrafficPermitted="true"` in a network security config |
| `SA-ANDROID-EXPORTED` | high | MASVS-PLATFORM-1 | an exported activity, service, receiver or provider with no `android:permission` |
| `SA-ANDROID-INTENT_FILTER` | medium | MASVS-PLATFORM-1 | an intent filter with no explicit `android:exported` |
| `SA-ANDROID-DEBUGGABLE` | high | MASVS-RESILIENCE-2 | `android:debuggable="true"` |

Launcher activities (the `MAIN`/`LAUNCHER` filter) are not reported as
unpermissioned exports; every app has one.

### `SA-IOS` Info.plist

| Rule | Severity | MASVS | What it looks for |
| --- | --- | --- | --- |
| `SA-IOS-ATS_ARBITRARY_LOADS` | high | MASVS-NETWORK-1 | `NSAllowsArbitraryLoads` true |
| `SA-IOS-ATS_WEB_CONTENT` | medium | MASVS-NETWORK-1 | `NSAllowsArbitraryLoadsInWebContent` true |
| `SA-IOS-ATS_EXCEPTION` | medium | MASVS-NETWORK-1 | `NSExceptionDomains` with `NSExceptionAllowsInsecureHTTPLoads` |
| `SA-IOS-URL_SCHEME` | low | MASVS-PLATFORM-1 | each `CFBundleURLSchemes` entry |

Only XML plists are parsed. A binary plist comes from a built app, which v0.1
does not inspect.

### `SA-DEPS` dependencies

| Rule | Severity | MASVS | What it looks for |
| --- | --- | --- | --- |
| `SA-DEPS-VULNERABLE` | advisory severity | MASVS-CODE-3 | a resolved version that OSV.dev lists as affected |
| `SA-DEPS-STALE` | low | MASVS-CODE-3 | a direct dependency with no release in `stale_after_months` (24) |
| `SA-DEPS-NO_OSV_ECOSYSTEM` | info | MASVS-CODE-3 | resolved packages OSV cannot match, currently CocoaPods |

Reads `pubspec.lock`, `package-lock.json` (v1 and v2/v3), `yarn.lock` (classic
and berry) and `Podfile.lock`. Severity comes from the advisory's
`database_specific.severity` (`CRITICAL`, `HIGH`, `MODERATE`, `LOW`); an advisory
without one is reported as medium rather than assumed safe.

**CocoaPods has no OSV ecosystem.** The API rejects it with
`invalid ecosystem` and it is absent from the published ecosystem list, so pods
are counted and reported as unverified instead of clean. That is deliberate: a
silent pass would be a lie.

### `SA-FIREBASE` Firebase rules

| Rule | Severity | MASVS | What it looks for |
| --- | --- | --- | --- |
| `SA-FIREBASE-FIRESTORE_WRITE` | critical | MASVS-AUTH-1 | `allow write: if true;` or `allow read, write;` |
| `SA-FIREBASE-FIRESTORE_READ` | high | MASVS-STORAGE-2 | `allow read: if true;` |
| `SA-FIREBASE-RTDB_WRITE` | critical | MASVS-AUTH-1 | `".write": true` |
| `SA-FIREBASE-RTDB_READ` | high | MASVS-STORAGE-2 | `".read": true` |

### `SA-BUILD` build hygiene

| Rule | Severity | MASVS | What it looks for |
| --- | --- | --- | --- |
| `SA-BUILD-NO_OBFUSCATION` | medium | MASVS-RESILIENCE-3 | a `flutter build apk/appbundle/ipa` command without `--obfuscate` or `--split-debug-info`, in CI files and scripts |
| `SA-BUILD-DART_DEFINE_SECRET` | high | MASVS-STORAGE-1 | `--dart-define=NAME=value` where the name looks like a credential |
| `SA-BUILD-MINIFY_DISABLED` | low | MASVS-RESILIENCE-3 | `minifyEnabled false` in `android/**/build.gradle` |

`--dart-define` values are compiled into the binary as constants, so they are not
secrets. The value is redacted in the report.

### `SA-PROTECT` app hardening

Hardening is only reported for an app that carries a session, identity or
payment flow. An app with nothing to protect gets a skip, not a lecture.

| Rule | Severity | MASVS | What it looks for |
| --- | --- | --- | --- |
| `SA-PROTECT-NO_PINNING` | high | MASVS-NETWORK-2 | no pin set, no pinned ATS domains and no pinning API actually called. A pinning package listed in `pubspec.yaml` is not pinning: the dependency has to be used |
| `SA-PROTECT-PINNING_DISABLED` | critical | MASVS-NETWORK-2 | pinning that is present and accepts every certificate: `badCertificateCallback` returning true, `onBadCertificate: (_) => true`, `trustAllCerts` |
| `SA-PROTECT-NO_BACKUP_PIN` | medium | MASVS-NETWORK-2 | a `<pin-set>` with a single pin |
| `SA-PROTECT-PIN_EXPIRED` | medium | MASVS-NETWORK-2 | a `<pin-set expiration="...">` whose date has passed |
| `SA-PROTECT-NO_ROOT_DETECTION` | medium | MASVS-RESILIENCE-1 | no root or jailbreak API called and no artefact check (`FlutterJailbreakDetection.jailbroken`, `JailMonkey.jailbroken`, `isRooted()`, su paths, Cydia) |
| `SA-PROTECT-NO_DEBUGGER_CHECK` | medium | MASVS-RESILIENCE-4 | no `isDebuggerConnected`, `TracerPid`, `ptrace` or equivalent |
| `SA-PROTECT-NO_INTEGRITY` | low | MASVS-RESILIENCE-4 | no Play Integrity or App Attest call |
| `SA-PROTECT-NO_SCREENSHOT_PROTECTION` | medium | MASVS-RESILIENCE-3 | no `FLAG_SECURE`, no `isCaptured` handling and no screenshot observer |
| `SA-PROTECT-NO_CLIPBOARD_PROTECTION` | low | MASVS-RESILIENCE-3 | no sensitive clipboard marking or clearing |
| `SA-PROTECT-NO_VPN_DETECTION` | low | MASVS-RESILIENCE-1 | no VPN check: no interface scan, no `TRANSPORT_VPN`, no platform VPN API and no detection call |

#### What the report says about each protection

A clean `SA-PROTECT` is a statement, not silence. Every scan prints one line per
area, detected or not, so nobody has to infer a protection from the absence of a
row:

```
App hardening (SA-PROTECT)
  pinning      detected  android/app/src/main/res/xml/network_security_config.xml  <pin-set expiration="2027-06-30">
  root         detected  lib/security.dart  final rooted = await FlutterJailbreakDetection.jailbroken;
  debugger     detected  lib/security.dart  static Future<bool> debuggerAttached() async {
  integrity    detected  lib/security.dart  final token = await channel.invokeMethod<String>('playIntegrityToken');
  screen       detected  lib/security.dart  await FlutterWindowManager.addFlags(FlutterWindowManager.FLAG_SECURE);
  clipboard    detected  android/app/src/main/kotlin/com/example/safe_app/ClipboardPlugin.kt  clip.description.extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
```

The same list is in the JSON report under `protection`, one entry per area with
`area`, `detected` and the file it came from.

#### `SA-PIN` checks the pins against the live server

`SA-PROTECT` reads the pins. `SA-PIN` proves them. For every pinned host it opens
a TLS connection, takes the chain the server sends, and compares each configured
pin against the certificates. Each host gets its own verdict.

**The digest is the part people get wrong.** Pinning compares the SHA-256 of the
*SubjectPublicKeyInfo* (SPKI) in most implementations, because the SPKI stays the
same when a certificate is reissued for the same key: an SPKI pin survives a
renewal. An app that hashes the whole certificate instead is also common, and
that pin breaks on every renewal even when the key never changed. Both are real,
so the check reads which one the code computes and compares that one:

- it looks at the hashing call (`sha256.convert(certificate.der)` means the whole
  certificate, `sha256.convert(spki)` means the SPKI);
- the source itself decides when it is unambiguous (an Android `<pin>`, an iOS
  `SPKI-SHA256-BASE64`, a `sha256/...` literal are SPKI);
- when it cannot tell, it compares both and the report says which one matched.

A fingerprint copied out of a browser's certificate viewer is usually the
whole-certificate digest, which is why a pin that looks right fails.

| Verdict | What it means | Report |
| --- | --- | --- |
| match | some configured pin matches a certificate in the chain, in the digest mode used. A backup pin counts: any pin matching any certificate is enough | no finding, `pinning live detected`, with the mode that matched |
| mismatch | no configured pin matches any certificate the server sent | `SA-PIN-MISMATCH`, critical |
| inconclusive | no network, connection refused, unknown host, a chain that could not be parsed, only the leaf readable, or a pin value that only exists at runtime | `SA-PIN-NOT-CHECKED` at info, and a `pinning live not detected` line with the reason |

A mismatch is critical because it is total: every user of that build gets a
connection error from that host. The usual cause is a stale pin after a
certificate rotation, or a pin written for an intermediate certificate when the
server starts sending a different chain.

Where pins are read from:

- Android: `<pin-set>` in a network security config, per `<domain-config>`. A
  `<pin-set>` in `<base-config>` applies to every host, so it is tried against the
  hosts the project actually talks to.
- iOS: `NSPinnedDomains` in `Info.plist`, `NSPinnedCAIdentities` and
  `NSPinnedLeafIdentities`.
- Dart: `sha256/...` literals, bare 64 hex, colon-separated hex, uppercase hex, a
  `const` list next to a host, a map keyed by host (one verdict per host), and
  `String.fromEnvironment(..., defaultValue: '...')`.
- Config files: JSON, YAML, `.env`, `.properties` and `.ini` files with a
  pin or fingerprint key and a host next to it.

A business PIN is not a certificate pin. A six digit passcode, `event.pin`,
`validPin` or an `otp` field produces nothing from this check: a value only counts
as a certificate pin when its literal is fingerprint shaped, when it is passed
into a real pinning API, or when it comes from a config key named for
fingerprints, `cert_pin`, `spki` or `pin_sha`.

These notices are notes, not problems: they print under `Notes (not problems)`,
they are capped at three lines per project, and they never add to the headline
finding count.

When the pin value only exists at runtime, as in
`AppConfig().configuredApp.fingerPrint.value`, the scan says so with the file and
line and does not guess. Supply the value instead:

```bash
secure_app scan . --pin api.example.com=AABB…,CCDD…
```

`--pin host=PIN[,PIN]` takes SPKI or whole-certificate SHA-256 in base64 or hex,
repeats for more hosts, and also works from `secure_app.yaml`:

```yaml
pins:
  api.example.com:
    - AABB…
    - CCDD…
```

`--offline` skips this check and says so. It never fails a scan because it could
not reach the network.

**A static scan proves what it can see, and nothing more.** A protection it does
not find is reported as *not detected*, never as *definitely missing*, and every
one of those findings says so in its own text. Detection is by pattern across
the project: a library that pins the certificate inside a closed source plugin,
or a check written in a way this tool does not recognise, will still read as not
detected. Treat a `SA-PROTECT` finding as a question to answer, not a verdict.

Fixtures: `test/fixtures/safe_flutter_app` has every protection and must report
none of them; `test/fixtures/unprotected_flutter_app` has a payment flow and no
hardening and must report every rule. Both scans are checked in:
[`docs/protection-scan.txt`](doc/protection-scan.txt).

### `SA-CONFIG` config notices

| Rule | Severity | What it means |
| --- | --- | --- |
| `SA-CONFIG-MUTE-EXPIRED` | info | a mute passed its `until` date, so its finding is reported again |

## Redaction library

The package ships the redactor it uses for its own evidence, so an app can use
the same rules and there is only one implementation of "do not print that
value". No dependencies.

```dart
import 'package:secure_app/redact.dart';

final redactor = Redactor();

redactor.redactUrl(Uri.parse('https://api.test/v1/pay?token=abc&page=2'));
// https://api.test/v1/pay?token=********&page=2

redactor.redactHeaders(<String, String>{
  'Authorization': 'Bearer eyJhbGciOiJIUzI1NiJ9...',
  'X-Api-Key': 'AIzaSy...',
  'content-type': 'application/json',
});
// {'Authorization': '********', 'X-Api-Key': '********', 'content-type': 'application/json'}

redactor.redactBody('{"user":{"email":"a@b.test"},"otp":483920,"order":"ORD-9931"}');
// {"user":{"email":"********"},"otp":"********","order":"ORD-9931"}
```

| Method | What it handles |
| --- | --- |
| `redactUrl(Uri)` | query parameters by key, values by pattern, user info, fragment |
| `redactHeaders(Map)` | header names are matched case and separator insensitively (`X-Api-Key`, `x-api-key`, `XAPIKEY`) |
| `redactBody(String)` | JSON (nested, by key and by pattern), form encoded (`a=1&b=2`), plain text |
| `redactForm(String)` | form bodies on their own |
| `redactValue(Object?)` | an already decoded JSON value |
| `redactText(String)` | free text: pattern masking only |
| `scan(String)` | the matches in free text, by rule name, without the values |
| `containsSensitive(String)` | true when `redactText` would change the text |

Default sensitive keys: `authorization`, `token`, `access_token`,
`refresh_token`, `cookie`, `session`, `api_key`, `secret`, `password`, `otp`,
`pin`, `cvv`, `pan`, `card`, `iban`, `account`, `msisdn`, `phone`,
`national_id`, `email`. Pass `sensitiveKeys:` to replace the list.

Patterns, masked whatever the key says: card numbers that pass Luhn, IBANs,
Egyptian mobile numbers and international numbers in the `+` form, 14 digit
Egyptian national ids, emails, bearer and basic tokens, PEM private key blocks
(RSA, EC, OpenSSH), and the common vendor prefixes (AWS, Stripe, GitHub, Slack,
Google, GitLab, OpenAI, SendGrid, npm, Shopify, JWT). Values that only look
numeric stay untouched: timestamps, order ids, UUIDs, amounts, commit hashes
and dates are covered by tests as non-matches.

`scan(text)` reports what a pattern recognised without returning the value, so
a log or a test can say "a card number leaked" and never repeat it:

```dart
redactor.scan('pay 4111111111111111 for a@b.test').map((m) => m.label);
// (card number, email)
```

The mask is a full mask by default: it hides the value and its length. When the
tail is what makes a support ticket actionable, ask for it:

```dart
final redactor = Redactor.keepLast(4);
redactor.redactHeaders(<String, String>{'x-api-key': 'abcdefghijklmnop'});
// {'x-api-key': '****mnop'}
```

### In a dio interceptor

```dart
import 'package:dio/dio.dart';
import 'package:secure_app/redact.dart';

class RedactingLogInterceptor extends Interceptor {
  RedactingLogInterceptor({Redactor? redactor}) : redactor = redactor ?? Redactor();

  final Redactor redactor;

  @override
  void onRequest(RequestOptions options, RequestInterceptorHandler handler) {
    print('> ${options.method} ${redactor.redactUrl(options.uri)}');
    print('> headers ${redactor.redactHeaders(options.headers.map((k, v) => MapEntry(k, '$v')))}');
    if (options.data != null) print('> body ${redactor.redactBody(options.data.toString())}');
    handler.next(options);
  }

  @override
  void onResponse(Response response, ResponseInterceptorHandler handler) {
    print('< ${response.statusCode} ${redactor.redactBody('${response.data}')}');
    handler.next(response);
  }
}
```

### With plain http

```dart
import 'package:http/http.dart' as http;
import 'package:secure_app/redact.dart';

final redactor = Redactor();

final response = await http.post(
  Uri.parse('https://api.test/v1/pay'),
  headers: <String, String>{'Authorization': 'Bearer $token'},
  body: '{"card":"4111111111111111"}',
);
// Log the request and the response, never the raw values.
debugPrint('request ${redactor.redactUrl(response.request!.url)}');
debugPrint('status ${response.statusCode}');
debugPrint('body ${redactor.redactBody(response.body)}');
```



## In-app guard library

`package:secure_app/guard.dart` is the runtime half of the package: the code you
ship inside the app, not the code you run from a terminal. It uses the same
redactor the scanner uses for its own evidence, so a value the report hides is a
value the logger hides. The last part, the threat response policy, is what turns
a detection into something the app does.

### SecureLogger

```dart
import 'package:secure_app/guard.dart';

final logger = SecureLogger(tag: 'checkout');
logger.info('charge started', data: {'card': '4111111111111111'});
// 2026-12-26T15:00:00.000 INFO [checkout] charge started {card: ********}

logger.logHeaders({'Authorization': 'Bearer eyJ...'});
logger.logBody('{"card":"4111111111111111","order":"ORD-9931"}');
logger.logUrl(Uri.parse('https://api.test/v1/pay?access_token=abc123'));
```

The message, the data map and the error are all redacted **before** a record
exists, so a sink cannot receive a raw token. The sink is swappable:

```dart
SecureLogger(tag: 'api', sink: MyBackendSink());   // your own class
SecureLogger(sink: BufferSink());                  // in-memory, for tests
const DeveloperSink();                             // the default: dart:developer
```

`SecureLogger.instance` is the app-wide default. Nothing sensitive reaches a
sink unredacted, and that is a test, not a promise.

### Capturing stray output

`SecureLogger` only covers what you send through it. The lines that actually
leak are the other ones: a `print` left in a hurry, a `debugPrint` inside a
widget, a helper that logs a whole response. `LogGuard` covers those two
channels.

```dart
import 'package:flutter/foundation.dart';
import 'package:secure_app/guard.dart';

void main() {
  final logs = LogGuard(strict: !kReleaseMode);
  logs.installDebugPrint();            // debugPrint: redacted in debug, silent in release
  logs.run(() => runApp(const App())); // print: redacted inside this zone
}
```

`print` is captured with a zone, so it has to wrap the code that prints.
`debugPrint` is replaced outright, so it applies to the whole isolate.

In development, strict mode turns a leak into a failure instead of a quiet fix:

```dart
final logs = LogGuard(strict: true);
print('card 4111111111111111');
// StrictRedactionException: print carried card number and was written as: card ********
```

The exception carries a `RedactionLeak`: which channel, which rule matched, and
the line as it would have been written. It never carries the original value, so
a failure message or a crash report cannot leak it a second time. In a test, one
line in the tear-down is enough:

```dart
addTearDown(logs.assertNoLeaks);
```

A release build never throws from a log call: the assert that makes strict mode
work is compiled out, and `debugPrint` is silenced. `handle(source, line)` runs
the same redaction for a channel of your own, such as a sink that writes to a
file.

#### What it covers, and what it does not

It covers the app's own output through `print` and `debugPrint`. It does not
cover:

- logs written inside third-party packages that use `dart:developer`, `stdout`
  or their own logger instead of `print`;
- native code: `Log.d` on Android, `NSLog` on iOS;
- isolates and zones the app did not start through the guard;
- anything written before the guard was installed.

Keep `SecureLogger` for your own code and the guard for everything else. Both
use the same `Redactor`, so a value one hides the other hides too.

### DeviceIntegrity

```dart
final integrity = DeviceIntegrity(client: defaultGuardClient());

final result = await integrity.isCompromised();
if (result.compromised) {
  logger.warn(result.summary);           // compromised: su-path, test-keys
  for (final signal in result.signals) {
    logger.warn('signal', data: {'name': signal.name, 'source': signal.source, 'detail': signal.detail});
  }
}
```

`isRooted()`, `isJailbroken()` and `isCompromised()` all return a
`DeviceIntegrityResult` with the signals that fired, never a bare bool. A result
carries `signals`, `sources` (which side answered: `dart`, `android`, `ios`) and
`unavailable` (which side could not answer, and why). A plugin that is not
registered lands in `unavailable`, so "no signal" is never confused with "clean".

| Source | Signals |
| --- | --- |
| Android native | `su` binaries in the usual paths, Magisk and root manager packages, `test-keys` in `Build.TAGS`, `generic`/`emulator` fingerprints, developer options and USB debugging |
| iOS native | Cydia and Sileo URL schemes, jailbreak paths (`/Applications/Cydia.app`, `/private/var/lib/cydia`, ...), a sandbox escape write probe |
| Dart, both | the same known paths, checked with `dart:io`, and the `PATH` environment |

### Developer options and USB debugging

Android has two exact settings for this, and the plugin reads both:
`Settings.Global.ADB_ENABLED` (USB debugging) and
`Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` (the developer options switch).
They arrive as signals in the same result as everything else, and they are told
apart, because USB debugging is the meaningful one: it is what lets a cable or
an already-installed tool talk to the running app.

```dart
final result = await integrity.isCompromised();
result.usbDebugging;        // Settings.Global.ADB_ENABLED is 1
result.developerOptions;    // Settings.Global.DEVELOPMENT_SETTINGS_ENABLED is 1
```

Neither one sets `result.compromised`, and that is deliberate: a development
phone is not a compromised phone, and an app that refused to run on one would be
uninstalled. They are a finding for the policy, which already knows the threat:

| Signal | Threat | Production default |
| --- | --- | --- |
| `usb-debugging` | `Threat.developer` | `log` |
| `developer-options` | `Threat.developer` | `log` |

So a production build reports them in the decision and does nothing else, and an
app that wants more says so with the calls it already has:

```dart
final policy = ThreatPolicy.production()
    .withAction(Threat.developer, ThreatAction.warn)          // or restrict
    .restrictFeature('transfer', when: {Threat.developer});
```

Staging logs them too; test and development allow them, because a QA device and
a developer's phone have both switched on. A name the app does not know still
reaches the policy, so nothing here is a closed list.

On iOS there is no equivalent user-facing switch, and no fake check is added. The
closest honest analogue the package already has is the debugger signal: on
Android, USB debugging is what makes an attached debugger possible, and on iOS a
debugger can attach without any user-visible toggle at all, so a debugger signal
is the thing to watch there. The jailbreak signals cover the other half, a device
modified to allow inspection. Neither is relabelled as "developer options".

### VPN awareness

`DeviceIntegrity.isVpnActive()` answers whether the device is behind a VPN, in
the same shape as the root checks: the signals that fired, the sources that
answered, and the sources that could not.

```dart
final vpn = await DeviceIntegrity().isVpnActive();
if (vpn.compromised) {
  // vpn.signals names the interface or the VPN transport.
  stepUpAuthentication();
}
```

Dart lists the interfaces and reports `vpn-interface` for `tun`, `ppp`, `tap`,
`utun` or `wg`. The plugin answers through `ConnectivityManager` and
`TRANSPORT_VPN` on Android, and through `CFNetworkCopySystemProxySettings` on
iOS. When the platform cannot answer, the result says so in `unavailable` and
the summary reads "not fully checked": a platform that stayed silent is never
reported as "no VPN".

On Android the plugin declares `android.permission.ACCESS_NETWORK_STATE`, which
merges into your app at build time. It is a normal permission, granted at
install, so there is nothing to ask the user for. If a device or a policy still
refuses the call, or the device is older than API 23 where the API does not
exist, the answer is null and the check reports "not fully checked" instead of
throwing into your app. The same rule covers the rest of the plugin: no check
takes the host app down because it could not answer.

What this cannot do: a VPN can be detected and still bypassed by an app that only
checks once at launch, iOS reports tunnels differently from Android, and a
detection signal is a reason to step up authentication or refuse a sensitive
flow, not a guarantee that the traffic is being read.

### ScreenGuard

```dart
final screen = ScreenGuard(client: defaultGuardClient());

await screen.enable();            // FLAG_SECURE on Android, a cover on iOS
await screen.disable();           // both are idempotent: one platform call each

final sub = screen.onScreenshot.listen((event) => logger.warn('screenshot taken'));

final recording = await screen.isScreenCaptured();   // true, false, or null
```

`enable()` and `disable()` issue one platform call each, however many times you
call them, so a screen can enable protection in `initState` and in
`didChangeDependencies` without paying twice.

### Threat response policy

The rest of the guard library detects and reports. `ThreatPolicy` decides. An
app states its response once, near `main`, instead of threading
`kReleaseMode` checks through every screen that shows something sensitive.

```dart
import 'package:secure_app/guard.dart';

final policy = ThreatPolicy.production()
    .restrictFeature('transfer', when: {Threat.root, Threat.hooking, Threat.vpn})
    .restrictFeature('cardDetails', when: {Threat.screenshot, Threat.screenRecording});

final guard = ThreatGuard(policy: policy, client: defaultGuardClient());
final decision = await guard.evaluate();

if (decision.blocked) {
  return showBlocked(decision);              // stop: the policy said block
}
if (!decision.allows('transfer')) {
  return showSafeMode(decision.restrictedFeatures);   // keep going, minus a feature
}
```

Five actions, in order of escalation:

| Action | What the app does |
| --- | --- |
| `allow` | nothing, and the threat is still listed in the decision |
| `log` | records it; nothing the user sees changes |
| `warn` | tells the user, and carries on |
| `restrict` | stays open, and takes the features named for that threat offline |
| `block` | stops |

The threats that come with the package are `root`, `hooking`, `debugger`,
`emulator`, `developer` (developer options or USB debugging), `vpn`,
`screenshot`, `screenRecording` and `integrity` (a tampered app). That list is not a limit; see [your own threats](#your-own-threats-and-your-own-environment).
Defaults, per environment:

| Threat | `production` | `staging` | `test` | `development` |
| --- | --- | --- | --- | --- |
| `root` | block | warn | warn | allow |
| `hooking` | block | warn | warn | allow |
| `debugger` | block | warn | allow | allow |
| `emulator` | restrict | allow | allow | allow |
| `developer` | log | log | allow | allow |
| `vpn` | warn | allow | allow | allow |
| `screenshot` | restrict | log | log | allow |
| `screenRecording` | restrict | log | log | allow |
| `integrity` | block | warn | warn | allow |

Production stops on the four that mean the app is not the app you shipped, only
warns on a VPN, because most people on a VPN are ordinary people, and only logs
developer options and USB debugging, because plenty of ordinary phones have them
on and a build that closed there would be uninstalled. Staging
never stops a tester's session. `test` never stops either, and allows a debugger
and an emulator outright: a QA device is expected to be rooted and attached to a
debugger, and a build that closes there is a build nobody can test. Development
allows everything.

A policy carries only what it changes, so it reads as the difference from the
default:

```dart
final staging = ThreatPolicy.staging()
    .withAction(Threat.root, ThreatAction.restrict)
    .restrictFeature('transfer', when: {Threat.root, Threat.vpn});
```

### Your own threats and your own environment

Neither the environment names nor the threat list is closed. A threat is a class
with static instances, and two threats are the same threat when their id is the
same, so a value you declare matches what the plugin reports and what a config
file names.

```dart
// A threat this package has never heard of, and an environment it has never
// heard of, in one policy.
const cardSkimmer = Threat('card-skimmer', 'a skimming overlay');

final policy = ThreatPolicy.custom(
  name: 'staging-eu',
  actions: {
    Threat.root: ThreatAction.block,
    Threat.vpn: ThreatAction.restrict,
    cardSkimmer: ThreatAction.block,
  },
  fallback: ThreatAction.warn,      // every threat this table does not name
  features: {'transfer': {Threat.vpn}},
);

final report = ThreatReport()..mark(cardSkimmer, detail: 'overlay over the pay button');
final decision = ThreatDecision.of(policy: policy, report: report);

decision.blocked;                 // true: cardSkimmer is block and it was reported
decision.allows('transfer');      // false: vpn is restrict and it is in the feature rule
decision.verdictFor(Threat.hooking).action;   // warn, from the fallback
```

`fallback` is what a threat the table does not name does. It defaults to
`ThreatAction.allow`, so a policy that forgets a threat does not silently start
blocking on it; pass `ThreatAction.block` or `ThreatAction.restrict` when a
forgotten threat should fail closed. Either way it is on the policy, in
`policy.toJson()` and in every verdict, so it is never a hidden default.

Because a threat compares by its id, a `const` map or set of threats is a
compile error: the compiler cannot hash them ahead of time. Use `final` for a
table of threats, as the package does for its own defaults.

A custom threat reaches the guard the same way a built-in one does: map the
signal your detector emits to it, and the policy decides.

```dart
final guard = ThreatGuard(
  policy: policy,
  client: defaultGuardClient(),
  signalThreats: {'overlay-found': cardSkimmer},
  signals: [IntegritySignal(name: 'overlay-found', source: 'my-detector')],
);
```

`signalThreats` adds to the names the package already knows, so your own name
does not cost you the built-in ones, and `signals` is where your detector's
findings go: the guard adds them to whatever the plugin reported and applies the
same policy to the result.

The same table can live in a file instead of in code. `toJson()` and
`fromJson()` round trip:

```json
{
  "name": "staging-eu",
  "fallback": "warn",
  "actions": {"root": "block", "vpn": "restrict", "card-skimmer": "block"},
  "features": {"transfer": ["vpn"]}
}
```

```dart
final policy = ThreatPolicy.fromJson(
  jsonDecode(File('security_policy.json').readAsStringSync()) as Map<String, Object?>,
);
```

`name`, `actions` and `fallback` are required in the JSON, so a table read from
config says what happens to a threat it does not name rather than inheriting a
default from the code. A threat id the package does not know becomes a threat of
its own; an unknown action name is an error, because there is nothing sensible
to do with it.

Naming a feature is half the rule. A feature goes offline when a threat named
for it is detected **and** that threat's action is `restrict` or `block`. That is
what lets one feature table serve every environment: production restricts, and
the same table in staging, where the action is `warn` or `allow`, bites nothing.
A feature the policy never mentions is always available.

`restrict` without any named feature still reports `decision.restricted`, so an
app can fall back to a safe mode it did not enumerate.

What the policy is not: a detector. It is only as good as the signals it is
given. Today the plugin reports root, jailbreak, emulator and VPN signals, sends
screenshot events, and answers whether the screen is being captured. It does not
report a hooking framework or a debugger yet, so those two reach the policy from
your own detector: emit a signal with one of the names below, or any other name,
which lands on `integrity` unless you map it.

```dart
final guard = ThreatGuard(
  policy: ThreatPolicy.production(),
  client: defaultGuardClient(),
  signalThreats: {'my-hook-scan': Threat.hooking},   // your detector, your name
);
```

The names the package and its plugin already emit:

| Signal | Threat |
| --- | --- |
| `su-path`, `root-manager-package`, `magisk-package`, `test-keys` | `root` |
| `jailbreak-path`, `jailbreak-url-scheme`, `cydia-url-scheme`, `sandbox-escape` | `root` |
| `emulator-fingerprint`, `emulator-property` | `emulator` |
| `usb-debugging`, `developer-options` | `developer` |
| `frida-module`, `frida-port`, `frida-server`, `hook-detected` | `hooking` |
| `debugger-attached`, `debugger-waiting` | `debugger` |
| `vpn-interface`, `vpn-transport` | `vpn` |
| `signature-mismatch`, `integrity-mismatch`, `repackaged` | `integrity` |
| `screenshot-taken` | `screenshot` |
| `screen-captured` | `screenRecording` |

A check that cannot answer is never read as clean: it lands in
`decision.unchecked`, and the decision's summary says so. A screenshot counts
for the rest of the session, because it cannot be undone; `guard.clearScreenshots()`
starts over. An app that learns about a screenshot another way, through its own
native module or a desktop window manager, reports it with
`guard.reportScreenshot()` and every `watch()` listener gets the new decision.
`guard.watch()` emits a new decision each time a screenshot or a recording is
reported, from the channel or from the app, so a screen can react without
polling.

### Protecting a screen, not the app

`ScreenGuard` switches the platform flag for the whole app. Most apps want it on
two or three screens instead: card details, a transfer, a KYC upload.
`ScreenProtection` keeps track of which screens asked for it, so one screen
turning it off does not switch it off underneath another.

```dart
final protection = ScreenProtection(guard: ScreenGuard(client: defaultGuardClient()));

await protection.enter('cardDetails');   // FLAG_SECURE on, cover on
await protection.enter('transfer');      // still on: two screens want it
await protection.leave('cardDetails');   // still on: transfer still wants it
await protection.leave('transfer');      // now off
```

In Flutter, `SecureScreen` makes both calls for you: on in `initState`, off in
`dispose`, so the screen underneath gets its own state back when this one is
popped.

```dart
Navigator.of(context).push(MaterialPageRoute<void>(
  builder: (_) => SecureScreen(
    name: 'cardDetails',
    protection: protection,
    child: const CardDetailsPage(),
  ),
));
```

The rules, which are the same on Android and iOS because both go through
`ScreenGuard`:

| Case | What happens |
| --- | --- |
| one screen enters and leaves | the flag goes on, then off |
| two screens, one leaves | the flag stays on until the last one leaves |
| the same screen enters twice | one protection, so a rebuild cannot leave it stuck on |
| a screen that enters and leaves in the same tick | the flag never goes on: the queued work reads the list when it runs |
| leaving a screen that was never entered | nothing, and no platform call |
| the platform refuses the call | the future throws, `isEnabled` stays honest, and the next screen still works |
| a name change (the same element, a new screen) | the old name is released and the new one taken, without an off-and-on in between |

The names are the app's own: the package keeps no list of screens and does not
care what they are called. Use `ScreenProtection` or `ScreenGuard` directly, not
both: a direct `guard.enable()` would be switched off again the next time the
last protected screen leaves.

`changes` is there for a lock icon or a banner: it emits `true` when the first
screen starts protecting and `false` when the last one leaves.

```dart
protection.changes.listen((protecting) => setState(() => locked = protecting));
```

### A cover with an unlock step

`SecureScreen` turns the platform flag on and renders nothing. When the screen
itself has to go blank while the app is out of focus, and come back only after
the owner proves it is them, wrap it in `GuardedScreen`:

```dart
final gate = GuardedScreenController();

GuardedScreen(
  controller: gate,
  protection: protection,        // optional: the platform flag as well
  name: 'cardDetails',
  onUnlockRequested: () async => await biometrics.authenticate(),  // your call
  child: const CardDetailsPage(),
);
```

What it does:

- Locks when the app goes inactive, hidden or paused, and covers the screen with
  an opaque surface before the app switcher takes its snapshot.
- Keeps the child in the tree, so a half-filled form survives the lock, and
  switches off its input and its semantics while the cover is up.
- Asks `onUnlockRequested` when the app comes back and the screen is locked. A
  `true` uncovers it; anything else, including a thrown error, leaves it
  covered. `onError` reports the throw instead of hiding it.
- `unlockOnResume: true` uncovers on resume without asking, for a screen that
  has nothing private on it.
- The app can drive the lock itself: `gate.lock()` on a session timeout,
  `gate.unlock()` after its own prompt.

The cover is opaque on purpose: a translucent one is a screenshot of the content
with a tint over it. Pass `cover:` to replace it with your own, as long as yours
is opaque too.

`GuardedScreen` also works with no platform flag at all (`protection` omitted).
That path is pure Dart, which is what a web or desktop build would need; see
[platforms](#platforms).

### Another app drawn over yours

An overlay drawn on top of the app takes the taps meant for it: the user aims at
your pay button and an invisible view over it gets the touch. This is
tapjacking, and the package acts on it rather than warning about it.

```dart
final guard = ScreenGuard(client: defaultGuardClient());

GuardedScreen(
  controller: gate,
  obscured: guard.onObscured,             // the platform's signal
  obscuredCover: const OverlayNotice(),   // optional: your own words
  child: const CardDetailsPage(),
);

// Or bind a banner of your own to the state:
if (gate.isObscured) showBanner('Another app is drawn over this screen');
```

On Android, two things happen:

- `filterTouchesWhenObscured` is set on the Flutter view, so the platform drops
  touches that land while another window is over it. Those touches never reach
  Dart at all.
- The window callback reads `FLAG_WINDOW_IS_OBSCURED` and
  `FLAG_WINDOW_IS_PARTIALLY_OBSCURED` from the motion event and reports changes
  on the `secure_app/guard/obscured` event channel. The flag belongs to one
  touch, so the cover clears on the next touch that is not obscured, and a
  window that is not touched again clears itself after 4 seconds instead of
  leaving the app covered forever.
- `GuardedScreen` covers the screen and refuses input while the flag is set,
  exactly as it does when locked, and uncovers itself when the flag clears. It
  does not lock: the screen comes back by itself. `isObscured` and `isCovered`
  on the controller are for a banner of your own; the cover is there whether or
  not you read them.

The flag is not only for malicious overlays: the platform also sets it for
accessibility overlays and some system windows, and drops those touches the same
way. The app covering itself is then consistent with what the platform has
already done with the tap, and it goes away when the overlay does.

On iOS there is nothing to detect, and the package does not pretend otherwise.
There is no overlay permission and no per-touch obscured flag, so `obscured`
emits nothing and `isObscured` stays false. The signals iOS does offer are about
something else: VoiceOver running, an app in the background, a system alert.
None of them means another view is harvesting touches, and using one as a
tapjacking detector would fire on users of assistive features. So the answer
there is: an iOS app cannot ask this question, and the gate behaves as it did
before.

### Platforms

| Platform | Screen flag | Cover in the switcher | Gate widget | Overlay (tapjacking) |
| --- | --- | --- | --- | --- |
| Android | `FLAG_SECURE`, which also blocks screenshots and recording | the system shows a blank card | works | detected; obscured touches dropped, screen covered |
| iOS | no flag; an opaque cover view on the key window | yes, instant on resign, faded out on resume | works | nothing to detect, nothing claimed |
| Web | not implemented | not implemented | the Dart gate alone would cover, but nothing hides the browser tab preview | not implemented |
| Windows | not implemented | not implemented | as above | not implemented |

Web and Windows are not wired: the plugin declares Android and iOS only, and
adding either means a real implementation (a `package:web` visibility listener
plus a DOM overlay for web, a C++ or FFI window hook for Windows), platform
declarations in `pubspec.yaml`, and a way to test it. That is its own piece of
work, not a flag.

### What is exact, and what is best effort

| Feature | How exact | Why |
| --- | --- | --- |
| FLAG_SECURE on Android | exact | the platform blanks screenshots and screen recordings of that window |
| Screenshots on Android | best effort | a MediaStore `ContentObserver` sees new image files; it can miss or double-count, and it does not fire on every OEM |
| Screen recording on Android | not supported | there is no supported API; `isScreenCaptured()` returns `null` rather than a guess |
| Screenshots on iOS | exact | `UIApplication.userDidTakeScreenshotNotification` is the documented signal |
| Screen recording on iOS | exact on iOS 11+ | `UIScreen.isCaptured` |
| Overlay over the app on Android | exact | `FLAG_WINDOW_IS_OBSCURED` is set by the platform on the touch itself, and the same flag drops the touch |
| Overlay over the app on iOS | not supported | no public API reports it; the nearest signals mean something else |
| Developer options and USB debugging on Android | exact | `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` and `Settings.Global.ADB_ENABLED` are the same flags the Settings screen writes |
| Developer options on iOS | not supported | there is no user-facing switch; the debugger and jailbreak signals are the honest analogue, and the README says so |
| App switcher cover on iOS | best effort | the cover hides the snapshot, but the system can still capture the frame first on some paths |
| Root detection on Android | best effort | a rooted device can hide files and packages; Play Integrity is the authoritative answer, and the scanner flags its absence |
| Jailbreak detection on iOS | best effort | the same arms race, with a smaller toolset |

Root and jailbreak detection is a speed bump. Treat a positive as a reason to
change behaviour, and a negative as "nothing found by these checks", never as
"this device is clean".

### Example

`example/` is a small Flutter app that uses all three: it blocks screenshots,
lists integrity signals, logs redacted traffic and shows screenshot events as
they arrive.

```bash
cd example
flutter pub get
flutter run
```

## Runtime checks (Android)

`secure_app runtime` installs the app on an emulator or a connected device and
tests whether its protections hold while it runs. Every check ends in a verdict
with the evidence that decided it, and anything the tool cannot conclude is
reported as inconclusive, never as a pass.

```console
$ secure_app runtime . --check                  # preflight only: adb, device, APK, package
$ secure_app runtime . --dry-run                # print the whole command plan, touch nothing
$ secure_app runtime . --avd Pixel_7_API_34     # boot this AVD and use it
$ secure_app runtime . --device emulator-5554   # pick one device explicitly
$ secure_app runtime . --apk build/app/outputs/flutter-apk/app-release.apk
$ secure_app runtime . --proxy-pinning          # pinning through mitmproxy, if it is installed
```

| Option | What it does |
| --- | --- |
| `--check` | Run the preflight and stop. Exit 5 when something is missing |
| `--dry-run` | Print every command a real run would issue and execute none of them |
| `--device <serial>` | Use this device. Required when more than one is attached |
| `--avd <name>` | Boot this AVD first |
| `--apk <file>` | Test this APK instead of the newest build output |
| `--allow-device` | Allow the resigning check on a physical device |
| `--proxy-pinning` | Run the pinning check through mitmproxy (opt-in) |
| `--screen <label>` | Label the screen the screenshot check captures |
| `--timeout <seconds>` | How long to watch the app after each action (default 12) |
| `--verbose` | Print every command before it runs |
| `--proxy-host`, `--proxy-port` | Where the emulator should send traffic (default `10.0.2.2:8080`) |

### The checks

| Check | What it does | Verdicts |
| --- | --- | --- |
| `root-reaction` | Roots the emulator, launches the app, watches logcat and the process | reacted, no reaction, inconclusive |
| `debugger-reaction` | Confirms a JDWP process, forwards it, launches and watches | reacted, no reaction, inconclusive |
| `signature-change` | Resigns the APK with a generated debug key, reinstalls, launches | reacted, no reaction, inconclusive |
| `screenshot-protection` | `screencap` while the app is in front, then measures the frame | reacted (blanked), no reaction (captured), inconclusive |
| `proxy-pinning` | Runs mitmproxy, installs its CA as a user and a system certificate, points the device proxy at it, and decides from the traffic | reacted, no reaction, inconclusive, skipped |
| `frida-reaction` | Opt-in. Starts frida-server on a rooted emulator, attaches, watches for a reaction | reacted, no reaction, inconclusive, skipped |

Exit codes: `0` every protection held or could not be concluded, `1` at least
one protection did not hold, `2` usage error, `5` preflight failed.



### The proxy test

`secure_app runtime --proxy-pinning` is the direct test of whether pinning is
actually enforced, and it is opt-in because it needs mitmproxy and a rooted
emulator.

What it does:

1. Starts `mitmdump` on the proxy port.
2. Installs mitmproxy's CA twice: as a user certificate
   (`/data/misc/user/0/cacerts-added/<hash>.0`) and, when `adb remount` succeeds,
   as a system CA in `/system/etc/security/cacerts/<hash>.0`. The hash is
   `openssl x509 -subject_hash_old`, which is the name Android expects. If the
   remount fails it continues with the user certificate and says so in the
   evidence.
3. Points the device proxy at mitmproxy and launches the app for the timeout.
4. Decides from what the proxy saw, not from the code:
   - **reacted**: the app logged a handshake failure, refused to connect or
     crashed. Pinning held on the requests it tried.
   - **no reaction**: mitmproxy decrypted requests from the app, which means the
     app accepted the injected certificate. Pinning is not enforced for those
     hosts, and the report names them and counts the requests. This fails the
     run, because an app that trusts any proxy certificate is an app whose
     traffic can be read on a hostile network.
   - **inconclusive**: no request reached the proxy in the window, so the test
     proves nothing either way.
5. Cleans up in a `finally`: proxy setting removed, user CA removed, system CA
   removed, the pushed file deleted, mitmdump stopped, the app force-stopped. The
   emulator is left as it was found.

What it proves, and what it does not: it proves the app does not accept a proxy
certificate on the paths it exercised during the window. It does not prove every
endpoint is pinned, and an app that never reached the network in the window
proves nothing at all. Read a no-reaction verdict as a real finding and an
inconclusive one as a reason to try again with the app driven further.

### The frida check

`secure_app runtime --frida` asks a different question from the rest: does the
app notice an instrumented process? It is opt-in, because it needs a binary the
tool will not download and a rooted device. Without `--frida` the check is listed
as **skipped**, not left out, so a reader can see it exists and was not asked for.

What it does:

1. Reads the device ABI (`ro.product.cpu.abi`).
2. Finds frida-server: `--frida-server <path>`, else `frida-server` on PATH.
3. `adb root`, then confirms `uid=0`.
4. Pushes the binary to `/data/local/tmp/secure_app_frida_server`, `chmod 755`.
5. Starts it, then confirms it is up: a live pid and port 27042 either listening
   in `/proc/net/tcp` or reachable through an adb forward.
6. Attaches with the `frida` CLI when it is installed and watches the app:
   a crash, an exit, a detection line in logcat, or the process dying right after
   the attach are all reactions.
7. Cleans up in a `finally`: kills frida-server, deletes the pushed binary and
   force-stops the app, even when the check throws.

The binary you must supply: download `frida-server-<version>-android-<abi>.xz`
from [github.com/frida/frida/releases](https://github.com/frida/frida/releases),
where the version matches your installed frida and the ABI is the one the check
printed. The tool never downloads it, and when it cannot find one it says exactly
that and continues with the other checks.

Device safety is the same as the rest of the runtime checks: it never roots a
physical phone, an emulator-only check is refused on a phone unless you pass
`--allow-device`, and more than one attached device without `--device` stops the
run at preflight.

What it cannot prove: a **no reaction** verdict means the app stayed up while an
instrumented process was attached. It does not prove the app fails to detect
frida, because the app may never have reached the screen that looks, and the tool
does not drive the UI. When the `frida` CLI is not installed no session is
attached at all, and the verdict is **inconclusive** rather than no reaction,
because the app was never actually instrumented.

### What the verdicts mean, and what they do not

- **reacted**: the app crashed, exited, logged a detection signal, rejected the
  intercepted connection, or returned a blank frame. The evidence lines are the
  logcat or command output that decided it.
- **no reaction**: the app kept running and said nothing. **This is not proof
  that the protection is missing.** The app may not have reached the screen that
  runs the check, and the tool does not drive the UI. Every no-reaction verdict
  says so in its own line.
- **inconclusive**: the tool could not decide. No su binary, no JDWP process
  (a release build is not debuggable), apksigner missing, a frame it cannot
  read. Inconclusive is a real answer, and it never counts as a pass.

A crash counts as a reaction, and the report says so rather than dressing it up
as a clean detection.

### Setup on macOS

```bash
# 1. Java and the Android command line tools
brew install --cask temurin
brew install --cask android-commandlinetools

# 2. The SDK packages, including an emulator image
export ANDROID_HOME="$HOME/Library/Android/sdk"
export PATH="$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$ANDROID_HOME/cmdline-tools/latest/bin:$PATH"
sdkmanager --install "platform-tools" "emulator" "system-images;android-34;google_apis;x86_64"
sdkmanager --licenses

# 3. adb is now on PATH
adb version
```

Android Studio does the same thing through its SDK Manager, and puts adb in
`~/Library/Android/sdk/platform-tools`. `keytool` ships with the JDK, and
`apksigner` with the SDK build-tools; the signature check needs both.

### Creating a rootable AVD

```bash
# A Google APIs image can be rooted with `adb root`; a Google Play image cannot.
avdmanager create avd -n secure_app_test -k "system-images;android-34;google_apis;x86_64" -d pixel_6

# Boot it headless and wait for it
emulator -avd secure_app_test -no-window -no-audio -no-snapshot &
adb wait-for-device
adb shell 'while [[ -z $(getprop sys.boot_completed) ]]; do sleep 1; done'

# Root it. adb restarts, then the shell is uid=0
adb root
adb shell id        # uid=0(root) ...
```

A Google Play image refuses `adb root` and has no `su`, so the root check reports
inconclusive with that exact reason instead of pretending. Use a Google APIs
image, or a rooted AVD you built yourself.

### Pinning under a proxy (optional)

The pinning check needs a proxy, so it is opt-in and non-blocking:

```bash
brew install mitmproxy
mitmproxy --listen-port 8080        # in one terminal
secure_app runtime . --proxy-pinning
```

The check sets the device proxy to `10.0.2.2:8080` (the host, from the
emulator), launches the app and watches for a TLS rejection. If mitmproxy is not
installed the check is **skipped**, and the report says the pinning answer is
still static only. It is not a failure. The proxy setting is cleared at the end
of the check either way.

### Safety

- The tool never roots a physical phone. Root reaction on a non-emulator is
  inconclusive with that reason.
- The resigning check is refused on a non-emulator unless `--allow-device` is
  passed, because it uninstalls and reinstalls the app.
- With more than one device attached, nothing runs until `--device` names one.
- Every command has a timeout, and a timeout is reported, never retried
  forever.

### What only a real device can prove

The whole runtime path is unit-tested against a fake process runner: device
selection, APK discovery, launch parsing, every verdict branch, the refusals and
the timeouts. What a fake cannot prove is what the emulator actually prints and
what the real tools return, so treat a first run on a fresh machine as a
shakedown: `--check`, then `--dry-run`, then a real run on one check at a time.

## Reports

- **Console**: a colored table (severity, check, MASVS, file:line, finding), then
  the counts and the verdict. Colors are off when the output is not a terminal,
  when `NO_COLOR` is set or when `--no-color` is passed.
- **JSON**: stable schema with `schemaVersion: "1"`, `tool`, `generatedAt`,
  `language`, `root`, `project`, `summary` (counts, `failOn`, `exitCode`),
  `findings[]` (each with `rule`, `check`, `severity`, `masvs`, `file`, `line`,
  `message`, `why`, `fix`, `evidence`, `reference`, `params`), `muted[]`,
  `skipped[]` and `checksRun[]`. Only JSON goes to stdout, so it can be piped.
- **HTML**: one standalone file, no external assets, bilingual with a language
  toggle, RTL for Arabic, print friendly.

Screenshots of the generated HTML report:
[`docs/report-screenshot-en.png`](doc/report-screenshot-en.png) and
[`docs/report-screenshot-ar.png`](doc/report-screenshot-ar.png).

The console report on the fixtures is in
[`docs/fixture-scan-console-en.txt`](doc/fixture-scan-console-en.txt) (English),
[`docs/fixture-scan-console-ar.txt`](doc/fixture-scan-console-ar.txt) (Arabic) and
[`docs/react-native-scan-console-en.txt`](doc/react-native-scan-console-en.txt)
(React Native).

## CI

```yaml
name: security

on:
  push:
    branches: [main]
  pull_request:

jobs:
  secure-app:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dart-lang/setup-dart@v1
        with:
          sdk: stable
      - name: Run secure_app
        run: |
          dart pub global activate secure_app
          dart pub global run secure_app scan . --format all --fail-on high
      - name: Upload the report
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: secure-app-report
          path: secure_app_report/
```

The step fails the build when a finding is at or above `--fail-on`. Use
`--fail-on none` while you triage, and `mute` entries with a date instead of
turning checks off.

`--offline` skips OSV.dev, pub.dev and npm entirely, for air gapped runners. The
report then lists the dependency check as skipped instead of clean.

## Privacy

The scan is local. With network access the only things sent out are package names
and resolved versions, to:

| Request | Sent | Purpose |
| --- | --- | --- |
| `POST https://api.osv.dev/v1/querybatch` | package name, ecosystem, version | find advisories |
| `GET https://api.osv.dev/v1/vulns/{id}` | advisory id | read severity and fixed version |
| `GET https://pub.dev/api/packages/{name}` | package name | last release date |
| `GET https://registry.npmjs.org/{name}` | package name | last release date |

No source code, file paths or findings are sent anywhere.

## Verified external interfaces

Everything below was checked against the live service or the published spec on
2026-12-25, not from memory.

| Interface | Verified how | Source |
| --- | --- | --- |
| OSV `POST /v1/querybatch` | live call, returns `{"results":[{"vulns":[{"id","modified"}]}]}` | <https://google.github.io/osv.dev/post-v1-querybatch/> |
| OSV `GET /v1/vulns/{id}` | live call, returns `database_specific.severity`, `aliases`, `affected[].ranges[].events[].fixed` | <https://google.github.io/osv.dev/get-v1-vulns/> |
| OSV `POST /v1/query` | live call with `{"package":{"name","ecosystem"},"version"}` | <https://google.github.io/osv.dev/post-v1-query/> |
| OSV ecosystems | live list; `Pub`, `npm`, `Maven` present, `CocoaPods` absent; the API answers `invalid ecosystem` for it | <https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt> |
| pub.dev package API | live call; `latest.published` is the last release date | <https://pub.dev/api/packages/http> |
| npm registry | live call; `dist-tags.latest` plus `time[<version>]` | <https://registry.npmjs.org/lodash> |
| MASVS control statements | fetched; v2.1 ids and wording used above | <https://github.com/OWASP/masvs/blob/master/OWASP_MASVS.yaml> |
| `pubspec.lock` format | parsed a real lockfile produced by `dart pub get` | <https://dart.dev/tools/pub/glossary#lockfile> |
| `package-lock.json` | parsed a real `lockfileVersion: 3` file produced by npm 10, and a v1 fixture | <https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json> |
| `yarn.lock` | unit tests for the classic (v1) and berry (v2+) shapes | <https://classic.yarnpkg.com/lang/en/docs/yarn-lock/> |
| `Podfile.lock` | unit test against the documented shape | <https://guides.cocoapods.org/using/using-cocoapods.html> |
| Flutter obfuscation flags | doc | <https://docs.flutter.dev/deployment/obfuscate> |
| Flutter `--dart-define` | doc | <https://docs.flutter.dev/deployment/environment> |
| `android:allowBackup` and auto backup | doc | <https://developer.android.com/guide/topics/manifest/application-element#allowbackup>, <https://developer.android.com/guide/topics/data/autobackup> |
| Android network security config | doc | <https://developer.android.com/privacy-and-security/security-config> |
| Android `exported` on API 31+ | doc | <https://developer.android.com/about/versions/12/behavior-changes-12#exported> |
| ATS keys | doc | <https://developer.apple.com/documentation/bundleresources/information-property-list/nsapptransportsecurity> |
| Custom URL schemes | doc | <https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app> |
| Firebase rules | doc | <https://firebase.google.com/docs/rules/basics>, <https://firebase.google.com/docs/database/security> |

## What this does not do

Not in v0.1, on purpose:

- **No runtime testing.** No emulator, no root detection, no Frida check, no
  debugger attach check, no signature change test. That is the next phase and it
  needs a full Android and iOS toolchain.
- **No binary inspection.** No APK, AAB or IPA reading, so permissions merged in
  from libraries, assets inside the archive, and secrets that only appear after
  compilation are out of reach. `--dart-define` is caught at the build command,
  not in the artifact.
- **No traffic interception.** `SA-DATA` reads code. It does not prove what the
  app actually sends.
- **No native project support.** Kotlin Multiplatform, and pure native Android or
  iOS apps, are not supported in v0.1.
- **Not a penetration test.** A clean report means the checks below found
  nothing, not that the app is secure.

Known limits worth knowing:

- CocoaPods dependencies are reported as unverified, because OSV has no
  CocoaPods ecosystem.
- `SA-DEPS-STALE` flags long release gaps, which also hits stable packages that
  simply do not need releases (the scanner flags its own `path` dependency this
  way). Raise `stale_after_months` or mute the rule for those.
- Secret detection is regex and entropy based, so it can miss a secret split
  across strings and can flag an unusual but harmless random string. Use
  `allowlist` for the second case.
- `yarn.lock` parsing is covered by unit tests but has not yet been run against a
  file generated by a real Yarn install.
- OSV advisories that carry only a CVSS vector are reported as medium; CVSS base
  score calculation is a TODO.

TODO for v0.2: score CVSS vectors, cover CocoaPods through the GitHub Advisory
Database, and add the runtime phase.

## Development

```bash
dart pub get
dart analyze          # no issues
dart test             # 271 tests, the pure Dart half
flutter test test_flutter   # 7 tests, the channels
dart run bin/secure_app.dart scan test/fixtures/vulnerable_flutter_app
```

### Fixtures

`test/fixtures/vulnerable_flutter_app` is a small Flutter app built to be
insecure on purpose: secrets in `lib/config.dart`, a token in SharedPreferences,
a leaky API client, a wide open manifest, ATS off, open Firestore and Realtime
Database rules, a CI workflow that builds without obfuscation, and a service
account JSON that a real project would have committed by accident. It is also
the fixture `secure_app fix` runs against.

`test/fixtures/vulnerable_react_native_app` is the React Native counterpart: an
`AsyncStorage` token, a token and an email in a query string, `console.log` of a
login response, analytics and crash reporting with identity data, an open
manifest, ATS off, open Firestore rules, and a real `package-lock.json` (npm 10,
`lockfileVersion: 3`) with lodash 4.17.20.

`test/fixtures/safe_flutter_app` is the same shape with every issue fixed, and it
is the negative test: the scan must report nothing.

Actual output of the scanner on the fixtures, produced with `--format all` with
network access (so the OSV advisories are included; `--offline` reports 46
findings on the Flutter fixture instead of 50):

```text
# test/fixtures/vulnerable_flutter_app
Findings: 50  (CRITICAL 8, HIGH 26, MEDIUM 12, LOW 3, INFO 1)  ·  Muted: 0  ·  Checks run: 8
Result: FAIL  (Fail on HIGH)

# test/fixtures/vulnerable_react_native_app
Findings: 21  (CRITICAL 1, HIGH 12, MEDIUM 8)  ·  Muted: 0  ·  Checks run: 8
Result: FAIL  (Fail on HIGH)

# test/fixtures/safe_flutter_app
Findings: 0
Result: PASS  (Fail on HIGH)
```

40 of the 41 rules above fire across the two vulnerable fixtures. The one that
does not, `SA-ANDROID-BACKUP_RULES`, needs a manifest that omits `allowBackup`
entirely, and is covered by a unit test instead.

Console output: [`docs/fixture-scan-console-en.txt`](doc/fixture-scan-console-en.txt),
[`docs/fixture-scan-console-ar.txt`](doc/fixture-scan-console-ar.txt) and
[`docs/react-native-scan-console-en.txt`](doc/react-native-scan-console-en.txt).
HTML and JSON for each scan are in `docs/fixture-scan/`,
`docs/react-native-scan/` and `docs/safe-fixture-scan/`.

### Adding a check

1. Create `lib/src/checks/my_check.dart` extending `Check`: give it an `id`
   (`SA-XXXX`), its `ruleIds`, the `supportedTypes`, and a `run` that returns
   `Finding`s.
2. Every finding needs a `messageKey` whose `<key>.title`, `<key>.why` and
   `<key>.fix` exist in `lib/src/i18n/en.dart` **and** `ar.dart`, plus a `masvs`
   id and a severity.
3. Register it in `lib/src/engine/registry.dart`.
4. Add it to the table above and to the README check list, and add a test that
   runs it against a fixture that should trip it.

## License

MIT. See [LICENSE](LICENSE).
