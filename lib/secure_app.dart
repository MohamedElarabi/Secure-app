/// Static security scanner for Flutter and React Native projects, mapped to
/// OWASP MASVS, with English and Arabic reports.
///
/// The CLI lives in `bin/secure_app.dart`; everything here is the library API,
/// so the same checks can run from your own tooling.
library;

export 'src/checks/android_manifest_check.dart';
export 'src/checks/build_hygiene_check.dart';
export 'src/checks/data_exposure_check.dart';
export 'src/checks/dependency_check.dart';
export 'src/checks/firebase_rules_check.dart';
export 'src/checks/ios_plist_check.dart';
export 'src/checks/pin_verify_check.dart';
export 'src/checks/protection_check.dart';
export 'src/checks/secrets_check.dart';
export 'src/checks/storage_check.dart';
export 'src/cli/runner.dart';
export 'src/config/config.dart';
export 'src/deps/cvss.dart';
export 'src/deps/deps_console.dart';
export 'src/deps/deps_fixer.dart';
export 'src/deps/deps_html.dart';
export 'src/deps/deps_report.dart';
export 'src/deps/deps_scanner.dart';
export 'src/deps/vuln_explainer.dart';
export 'src/engine/check.dart';
export 'src/engine/project.dart';
export 'src/engine/registry.dart';
export 'src/engine/scan_context.dart';
export 'src/engine/scanner.dart';
export 'src/fix/diff.dart';
export 'src/fix/fix_action.dart';
export 'src/fix/fix_applier.dart';
export 'src/fix/fix_engine.dart';
export 'src/fix/fix_reporter.dart';
export 'src/fix/fixers.dart';
export 'src/i18n/ar.dart';
export 'src/i18n/en.dart';
export 'src/i18n/strings.dart';
export 'src/models/data_class.dart';
export 'src/models/finding.dart';
export 'src/models/lockfile.dart';
export 'src/models/protection_status.dart';
export 'src/models/scan_result.dart';
export 'src/models/severity.dart';
export 'src/net/http_client.dart';
export 'src/net/osv_client.dart';
export 'src/net/release_client.dart';
export 'src/pinning/asn1.dart';
export 'src/pinning/pin_extractor.dart';
export 'src/pinning/pins.dart';
export 'src/pinning/tls_probe.dart';
export 'src/reporters/console_reporter.dart';
export 'src/reporters/html_reporter.dart';
export 'src/reporters/json_reporter.dart';
export 'src/reporters/reporter.dart';
export 'src/runtime/adb.dart';
export 'src/runtime/apk.dart';
export 'src/runtime/environment.dart';
export 'src/runtime/frida_download.dart';
export 'src/runtime/mitm.dart';
export 'src/runtime/checks.dart';
export 'src/runtime/png_probe.dart';
export 'src/runtime/process_runner.dart';
export 'src/runtime/runtime_engine.dart';
export 'src/runtime/runtime_reporter.dart';
export 'src/runtime/verdict.dart';
export 'src/util/ansi.dart';
export 'src/util/atomic_write.dart';
export 'src/util/entropy.dart';
export 'src/util/git_status.dart';
export 'src/util/glob.dart';
export 'src/util/redact.dart';

export 'redact.dart';

/// Version of this package, kept in step with pubspec.yaml.
const String secureAppVersion = '0.4.1';
