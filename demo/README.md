# secure_app_demo

One screen, five sections, every secure_app feature working and printing its
result on the screen. No console needed.

```
1. Redacting logger       a fake payment call: bearer header, card number in the body,
                          phone number in the URL, and the redacted lines a sink receives
2. dio interceptor        a real request to jsonplaceholder.typicode.com through
                          SecureDioLogger, with the redacted request and response
3. Device integrity       isCompromised(), the verdict, and every signal with its source
4. Screen guard           enable / disable, whether it is active, screenshots detected
5. Guard file             the guard an app ships, and its dio interceptor
6. Scan commands          the three commands, in the app
7. Threat response        five policies, and a screenshot that pushes a new decision
8. Per-screen protection  FLAG_SECURE on one screen, on and off as it opens and closes
```

## What is in the zip

```
secure_app_demo/     this app
secure_app/          the package it depends on, vendored so it runs as unpacked
```

`pubspec.yaml` points at it with `path: ../secure_app`, so unpack the zip and the
paths already line up. Nothing else to download except the pub packages.

## Run it, in this order

The zip ships **without** `android/` and `ios/`, on purpose. Those folders are
generated code that belongs to your Flutter version: a template written by an
older SDK is the usual reason a project fails to build on a newer one. So the
first command regenerates them with *your* SDK, and it leaves `lib/`, `test/`
and `pubspec.yaml` untouched.

```bash
cd secure_app_demo
flutter create . --platforms=android,ios --project-name secure_app_demo --org com.secureapp
flutter pub get          # resolves dio and the vendored secure_app
flutter run              # pick a device or an emulator
```

`flutter create .` only adds what is missing; it does not overwrite an existing
`lib/main.dart` or `test/widget_test.dart` (verified on 3.50.4 and 3.52.0).

The zip contains no `pubspec.lock`, no `.idea/`, no `build/` and no
`.dart_tool/`: those are generated per SDK, and a stale one is the usual reason a
project fails to build on a newer Flutter. If it does add a
`test/widget_test.dart` on some version, it is the counter template and can be
deleted: this app's own tests live in the same file name on purpose, so a
regeneration normally leaves them alone.

Then, from the same directory, the scanner side:

```bash
dart run secure_app scan .
dart run secure_app fix --dry-run
dart run secure_app runtime . --check
```

`dart run` works because `flutter pub get` has written the package config; the
CLI itself is pure Dart. If `dart run` ever complains, run `flutter pub get`
again and retry.

`runtime . --check` needs adb and a device; without them it says exactly what is
missing and exits 5, which is the honest answer rather than a fake pass.

**The demo fails its own scan, on purpose.** `dart run secure_app scan .` reports
8 findings here, and four of them are the strings this demo exists to show: a JWT
literal and a phone number in a query string that the logger is supposed to
redact, plus the hardening this app does not ship (no pinning, no debugger
check, no integrity attestation, no clipboard handling). The scan is finding
real patterns in real code; that is the demonstration, not a defect in the demo.
If you want the scanner quiet on this project, mute those rules in
`secure_app.yaml` with a reason, which is also what the config is for.

## The controls at the top

The first card is the whole gate, and every control in it drives the real
package: `GuardedScreen`, `GuardedScreenController`, `ScreenGuard` and its
obscured stream, `lock()` and `unlock()`. Nothing there is simulated state.

| Control | On | Off |
| --- | --- | --- |
| Overlay protection | another app drawn over the window covers the screen and refuses taps (Android) | the stream is not wired into the gate at all, so nothing covers and taps go through |
| Lock in the background | leaving the app covers the screen | leaving it does not |
| Ask before unlocking | coming back shows a prompt; Unlock uncovers, Stay covered leaves it covered | coming back uncovers without asking |
| Scope: One screen | only the protected screen is wrapped | |
| Scope: Whole app | the gate wraps the whole app, the way the package README's `MaterialApp.builder` example does | |

The row under the controls is the device reading: developer options on or off,
USB debugging on or off, and whether that surfaced as a finding in the integrity
result (`Threat.developer`). It comes from the real `isCompromised()` result.

Under the controls, one line always says where things stand: `Locked` and
`Obscured`, then the position of each switch and the scope. A person watching
never has to guess why the screen is covered.

Two screens are one tap away:

- **Protected screen**: card number, balance, a transfer. In one-screen mode it
  is wrapped in its own `GuardedScreen`; in whole-app mode the app-level gate
  covers it.
- **Unprotected screen**: the same data with no guard, so the difference is
  visible by navigating. In one-screen mode nothing ever covers it.

The prompt is drawn above the gate on purpose: a dialog pushed through the
navigator would sit under the cover, where nobody could answer it.

## Languages

The button in the app bar switches between English and العربية, and the whole
app follows: the words, the text direction, and Material's own text. The first
launch follows the phone's locale, and the choice is kept for the session.

Every visible string lives in `lib/l10n.dart`, in two maps, and a test fails if
one language has a key the other does not. Technical names stay as they are in
both: `GuardedScreen`, `Threat.developer`, `usb-debugging`,
`Settings.Global.ADB_ENABLED`, the command lines.

## What each section really does

**1. Logger.** `SecureLogger` writes into a `BufferSink`, and the panel shows the
sink's lines. The card number, the bearer token and the phone number are masked
before a record exists, so the panel is showing what any sink would receive.

**2. dio.** `SecureDioLogger` is an `Interceptor` that sends the URL through
`logUrl`, the headers through `logHeaders` and the body through `logBody`. The
request goes to a public test endpoint, so this section needs network access. If
the request fails, the panel shows the redacted failure instead of pretending.

**3. Integrity.** `isCompromised()` asks the native plugin and the Dart probe.
The panel has three states, and they never blur into each other:

| Panel | Meaning |
| --- | --- |
| `COMPROMISED` plus a list | signals fired; each line names the signal and the side that found it (`su-path [android] /system/xbin/su`) |
| `No signals. The device looks clean.` | every source answered and none fired; the panel lists which sources answered (`dart, native`) |
| `NOT FULLY CHECKED` plus the gaps | a source could not answer; the panel says which side and why, and it never shows a clean verdict it could not earn |

A missing answer is never shown as clean.

**4. Screen guard.** `enable()` sets FLAG_SECURE on Android and installs a cover
on iOS; `disable()` removes it. The counter is the `onScreenshot` stream: a
MediaStore observer on Android, `userDidTakeScreenshotNotification` on iOS. Take
a screenshot while the app is open and watch it count. With protection enabled
on Android the capture comes out blank, which is the point.

**5. Guard file and its dio interceptor.** `lib/guard/secure_app_guard.dart` is
the pattern an app ships: one `SecureAppGuard` built on the package's
`guard.dart` exports, with the extra sensitive keys an app needs, a
`closeOnVpn` policy, and `logDioRequest` / `logDioResponse` / `logDioError`.
`lib/guard/guard_dio_interceptor.dart` is the interceptor that calls them. The
button runs one request and one failing request through it with a card number, a
transaction id and a bearer token in the payload, and the panel shows exactly
what the sink received.

**6. Commands.** The three commands above, also on the screen.

**7. Threat response policy.** The same device, evaluated five times: with the
four environments the package ships (production, staging, test, development) and
with `staging-eu`, which is built from scratch. The second button, "Simulate a
screenshot", reports a screenshot through `reportScreenshot()`; the panel then
shows the decision that arrived through `watch()`, with no polling anywhere. Every line in the panel comes from the policy, not from the
screen. `lib/guard/policy.dart` holds all four.

`staging-eu` is the part of the API that is not an environment this package
ships. It has a name the app chose, three actions it chose, a `fallback` of
`warn` for every threat it does not name, and a threat the app declared itself:

```dart
static const Threat cardSkimmer = Threat('card-skimmer', 'a skimming overlay');

static ThreatPolicy stagingEu() => ThreatPolicy.custom(
      name: 'staging-eu',
      actions: {
        Threat.root: ThreatAction.block,
        Threat.vpn: ThreatAction.restrict,
        cardSkimmer: ThreatAction.block,
      },
      fallback: ThreatAction.warn,
      features: features,
    );
```

The package has never heard of `card-skimmer`, and it does not need to. The demo
maps its own detector's signal name to it and reports one signal, so the policy
has something of its own to decide about:

```dart
DemoSecurityPolicies.guard(
  DemoSecurityPolicies.stagingEu(),
  client,
  signals: const [IntegritySignal(name: 'overlay-found', source: 'demo')],
);
```

That signal is simulated in the demo, and the panel says so. In a real app it
would come from whatever finds the overlay.

**8. Per-screen protection.** FLAG_SECURE on one screen instead of the whole
app. The button pushes a card screen wrapped in `SecureScreen`, so protection
goes on when it opens and off when it is popped; the panel shows which screens
are protected and whether the flag is on. Pop the screen and watch it change.

```dart
Navigator.of(context).push(MaterialPageRoute<void>(
  builder: (_) => SecureScreen(
    name: 'cardDetails',
    protection: protection,      // ScreenProtection(guard: screen)
    child: const CardDetailsPage(),
  ),
));
```

The same `ScreenProtection` can be shared by every screen that needs it: two
protected screens on the stack both count, and the flag stays on until the last
one leaves.

## When another app is drawn over the demo (Android only)

With overlay protection on and the scope set to whole app, on Android the
package sets `setFilterTouchesWhenObscured(true)` on the Flutter view. Open
something floating over the app, a chat head or another app's overlay, and touch
the screen: it goes opaque and reads

```
Another app is drawn over this screen
Input is blocked until it goes away.
```

Those taps do not reach the app while that is up, and the cover clears on the
next touch that is not obscured, or after four seconds without one. In
one-screen mode the same thing happens only on the protected screen, which is
the point of the scope switch.

iOS has no equivalent signal, so on iOS nothing appears. The package README says
why rather than pretending otherwise.

## One feature table, five policies

`DemoSecurityPolicies` names the app's own features, `transfer` and
`cardDetails`, and the threats that should take each one offline. That table is
identical in all three policies. What differs is the action:

| | production | staging | test | development | staging-eu |
| --- | --- | --- | --- | --- | --- |
| root or jailbreak | `block` | `restrict` | `warn` | `allow` | `block` |
| hooking | `block` | `restrict` | `warn` | `allow` | `warn` (fallback) |
| debugger | `block` | `warn` | `allow` | `allow` | `warn` (fallback) |
| tampered app | `block` | `warn` | `warn` | `allow` | `warn` (fallback) |
| emulator | `restrict` | `allow` | `allow` | `allow` | `warn` (fallback) |
| VPN | `restrict` | `allow` | `allow` | `allow` | `restrict` |
| screenshot | `restrict` | `log` | `log` | `allow` | `warn` (fallback) |
| screen recording | `restrict` | `log` | `log` | `allow` | `warn` (fallback) |
| `card-skimmer`, the app's own | `allow` (fallback) | `allow` (fallback) | `allow` (fallback) | `allow` (fallback) | `block` |

So on a rooted device production closes, staging keeps the session with
`transfer` and `cardDetails` offline, test keeps everything and only warns,
development ignores it, and staging-eu closes because it chose `block` for root.
On a VPN, production and staging-eu keep the app open and take the money screens
offline, while staging, test and development do nothing. On an emulator, which is
where this demo usually runs, production restricts, staging and test allow,
development allows, and staging-eu warns through its fallback.

The point of the contrast: the security decision is one table in one place, and
the environment decides how hard it bites. Nothing in the app's screens changes
between them.

Two things the panel will show that are easy to miss:

- A check that could not answer is listed as `not checked`, never as clean. On a
  desktop or a test, the plugin is not registered, so that line is expected.
- A screenshot stays counted for the rest of the session, because it cannot be
  undone. `clearScreenshots()` starts over.

## Using the guard inside a dio logger

Copy the two files out of `lib/guard/`, then:

```dart
import 'package:dio/dio.dart';
import 'guard/guard_dio_interceptor.dart';
import 'guard/secure_app_guard.dart';

final dio = Dio()..interceptors.add(GuardDioInterceptor());

// Optional: a launch check, and a VPN policy.
SecureAppGuard.instance.closeOnVpn = false; // true closes the app on a VPN
if (!await SecureAppGuard.instance.start()) {
  // compromised device, or a VPN and closeOnVpn was set
}
```

What the three calls do:

| Call | What reaches the sink |
| --- | --- |
| `logDioRequest` | method and redacted URL, redacted headers, redacted body |
| `logDioResponse` | status and path, redacted body |
| `logDioError` | the `DioException` type, the path, the status code and the redacted error body |

Change the `tag`, the extra sensitive keys and the VPN policy in
`SecureAppGuard` to match the app. Nothing else needs to change: the redactor
runs before a record exists, so the sink never sees a raw card number, token or
transaction id.

## Honest limits

- Root and jailbreak detection is a speed bump. A negative means "these checks
  found nothing", not "this device is clean".
- Android screen-recording detection has no supported API, so it is not offered.
- Screenshot detection on Android watches the MediaStore; it can miss or
  double-count on some OEMs.
- The `dio` section needs a network; everything else works offline.
- The guard's VPN check can detect a VPN and still be bypassed by an app that
  only checks once at launch, and iOS reports tunnels differently from Android.
  `closeOnVpn` is a product decision, not a security guarantee.

## If the build fails

If the build fails on a Flutter version different from the one the project was
generated with, the fix is almost always the generated artifacts, not the code:

```bash
flutter clean
rm pubspec.lock          # on Windows: del pubspec.lock
flutter pub get
```

That is the sequence that fixed the same failure on Flutter 3.58.1. A
`pubspec.lock` and a `build/` directory written by an older SDK are the usual
cause, and this project ships neither.

If that does not do it, and the crash is inside the Flutter tool itself (a report
under `secure_app_demo/flutter_01.log`, or "Null check operator used on a null
value" during `flutter assemble`), then:

1. Delete `android/` and `ios/`, then run
   `flutter create . --platforms=android,ios --project-name secure_app_demo --org com.secureapp`
   so the platform folders match your SDK, then `flutter pub get` again.
2. `flutter doctor -v`, and send `flutter_01.log` with it.

The failing command in that case is the tool compiling Dart, before any of this
code is reached.

## Tests

```bash
flutter test
```

The widget tests drive the demo against a fake `GuardClient` (the app takes one
as a constructor argument) and a fake overlay stream: the panels, the overlay
switch, the background lock switch, the unlock question with both answers, the
scope change, and the language switch with the direction it produces. A separate
test proves the two language maps have the same keys and that no string is
empty in either.

The developer row is read from the device integrity result, never set by the
demo. It is re-read at launch, on every return to the app, and by its own
button, so turning USB debugging off in the phone's settings and coming back
changes what it shows.
