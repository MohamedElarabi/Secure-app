import 'package:xml/xml.dart';

import '../engine/check.dart';
import '../engine/project.dart';
import '../engine/scan_context.dart';
import '../models/finding.dart';
import '../models/protection_status.dart';
import '../models/severity.dart';

/// Looks for the app hardening a static scan can see: certificate pinning,
/// root and jailbreak detection, debugger and integrity checks, and screen and
/// clipboard protection.
///
/// Every absence finding says "not detected" and says why: a static scan proves
/// what it can see, never that something is missing from the app.
class ProtectionCheck extends Check {
  @override
  String get id => 'SA-PROTECT';

  @override
  List<String> get ruleIds => const <String>[
        'SA-PROTECT-NO_PINNING',
        'SA-PROTECT-PINNING_DISABLED',
        'SA-PROTECT-NO_BACKUP_PIN',
        'SA-PROTECT-PIN_EXPIRED',
        'SA-PROTECT-NO_ROOT_DETECTION',
        'SA-PROTECT-NO_DEBUGGER_CHECK',
        'SA-PROTECT-NO_INTEGRITY',
        'SA-PROTECT-NO_VPN_DETECTION',
        'SA-PROTECT-NO_SCREENSHOT_PROTECTION',
        'SA-PROTECT-NO_CLIPBOARD_PROTECTION',
      ];

  /// Severity per rule, so the docs and the tests read from one place.
  static const Map<String, Severity> severities = <String, Severity>{
    'SA-PROTECT-NO_PINNING': Severity.high,
    'SA-PROTECT-PINNING_DISABLED': Severity.critical,
    'SA-PROTECT-NO_BACKUP_PIN': Severity.medium,
    'SA-PROTECT-PIN_EXPIRED': Severity.medium,
    'SA-PROTECT-NO_ROOT_DETECTION': Severity.medium,
    'SA-PROTECT-NO_DEBUGGER_CHECK': Severity.medium,
    'SA-PROTECT-NO_INTEGRITY': Severity.low,
    'SA-PROTECT-NO_VPN_DETECTION': Severity.low,
    'SA-PROTECT-NO_SCREENSHOT_PROTECTION': Severity.medium,
    'SA-PROTECT-NO_CLIPBOARD_PROTECTION': Severity.low,
  };

  @override
  Set<ProjectType> get supportedTypes => const <ProjectType>{
        ProjectType.flutter,
        ProjectType.reactNative,
        ProjectType.unknown,
      };

  /// Words that mean the app moves money, identity or a session. Hardening is
  /// only expected where there is something to harden.
  static final RegExp _sensitiveFlow = RegExp(
    r'(auth|login|sign[_-]?in|token|password|otp|payment|checkout|stripe|paymob|wallet|iban|transfer|bank|card)',
    caseSensitive: false,
  );

  /// Source files worth reading for a hand written protection.
  /// Source and configuration only. `pubspec.yaml` is deliberately excluded:
  /// listing a pinning package is not using it, and a dependency name must
  /// never read as a protection.
  static const Set<String> _sourceExtensions = <String>{
    'dart',
    'kt',
    'java',
    'swift',
    'm',
    'mm',
    'js',
    'jsx',
    'ts',
    'tsx',
    'xml',
    'plist',
    'gradle',
    'kts',
  };

  // ---------------------------------------------------------------- pinning
  /// Real pinning APIs, not package names. A dependency that is declared and
  /// never called pins nothing, so it must not count.
  static final List<RegExp> _pinningEvidence = <RegExp>[
    RegExp(r'SecureHttpClient\.(checkConnexion|get|post)'),
    RegExp(r'setTrustedCertificates\s*\('),
    RegExp(r'SecurityContext\s*\(\s*withTrustedRoots'),
    RegExp(r'addTrustedCertificate|setTrustedCertificatesBytes'),
    RegExp(r'CertificatePinner|TrustKit|ServerTrustPolicy|serverTrustPolicy'),
    RegExp(r'SecTrustEvaluateWithError|SecTrustCopyPublicKey|SecTrustEvaluate'),
    RegExp(r'NSPinnedDomains|NSPinnedLeafIdentities|NSPinnedCAIdentities'),
    RegExp(r'<pin-set|<pin\s+digest'),
    RegExp(r'sslPinning|ssl_pinning|CertificatePinning\.'),
  ];

  /// A pinning setup that accepts every certificate is worse than none: it
  /// reads as protection in review and verifies nothing.
  static final List<RegExp> _pinningDisabled = <RegExp>[
    RegExp(
        r'badCertificateCallback\s*=\s*\([^)]*\)\s*(?:async\s*)?(?:=>|{)\s*true'),
    RegExp(r'onBadCertificate\s*:\s*\([^)]*\)\s*=>\s*true'),
    RegExp(
        r'trustAllCerts|TrustAllCerts|trustAllCertificates|ALLOW_ALL_HOSTNAME_VERIFIER'),
    RegExp(r'allowBadCertificates\s*:\s*true'),
    RegExp(r'badCertificateCallback\s*=\s*\([^)]*\)\s*=>\s*true'),
  ];

  /// Root and jailbreak detection as it is actually called. A package name in
  /// an import or a comment is not a check: the API has to be invoked.
  static final List<RegExp> _rootDetection = <RegExp>[
    RegExp(
        r'FlutterJailbreakDetection\.(jailbroken|developerMode|isJailBroken|isDeveloperMode)'),
    RegExp(
        r'JailMonkey\.(jailbroken|isJailbroken|canMockLocation|isDevelopmentModeEnable|isOnExternalStorage)'),
    RegExp(r'RootBeer\s*[.(]|RootChecker\s*\(|SafetyNetHelper'),
    RegExp(
        r'\b(isRooted|isDeviceRooted|checkRoot|detectRoot|rootDetection|isJailbroken|checkJailbreak)\s*\('),
    RegExp(r'/system/app/Superuser\.apk|/system/xbin/su|/sbin/su|Cydia\.app'),
    RegExp(
        r'jailbreakDetection|rootDetection|isCompromised|detectRoot|checkRoot'),
  ];

  /// A real VPN check, as it is actually called.
  static final List<RegExp> _vpnDetection = <RegExp>[
    RegExp(r'NetworkInterface\s*\.\s*list'),
    RegExp(r'''['"]\s*(?:tun|ppp|tap)\d*['"]'''),
    RegExp(r'TRANSPORT_VPN|NetworkCapabilities\s*\.\s*TRANSPORT_VPN'),
    RegExp(r'ConnectivityManager|getNetworkCapabilities|activeNetwork'),
    RegExp(r'NEVPNManager|CFNetworkCopySystemProxySettings|__SCOPED__'),
    RegExp(
        r'\b(isVpnActive|isVpnConnected|vpnActive|checkVpn|detectVpn|isVpnOn)\s*\('),
    RegExp(r'VpnDetector|VpnService\s*\.\s*SERVICE_INTERFACE'),
  ];

  static final List<RegExp> _debuggerCheck = <RegExp>[
    RegExp(r'isDebuggerConnected|android\.os\.Debug|Debug\.waitingForDebugger'),
    RegExp(r'TracerPid|/proc/self/status|ptrace'),
    RegExp(r'P_TRACED|sysctl\s*\(.*KERN_PROC'),
    RegExp(r'detectDebugger|debuggerAttached|isDebuggerAttached'),
  ];

  static final List<RegExp> _integrityCheck = <RegExp>[
    RegExp(
        r'IntegrityManager|IntegrityTokenRequest|com\.google\.android\.play:integrity|play[_-]?integrity',
        caseSensitive: false),
    RegExp(
        r'DCAppAttestService|DeviceCheck|AppAttest|attestKey|generateAssertion'),
    RegExp(r'SafetyNet|attest\('),
  ];

  static final List<RegExp> _flagSecure = <RegExp>[
    RegExp(r'FLAG_SECURE|WindowManager\.LayoutParams\.FLAG_SECURE'),
    RegExp(r'flutter_windowmanager|setFlags\(.*FLAG_SECURE'),
    RegExp(r'setSecureFlag|secureScreen|preventScreenshot'),
  ];

  /// The APIs that actually cover the screen, not the word "screenshot".
  static final List<RegExp> _screenshotProtection = <RegExp>[
    RegExp(r'applicationWillResignActive|sceneWillResignActive'),
    RegExp(
        r'capturedDidChangeNotification|UIScreen\.main\.isCaptured|UIScreen\.capturedDidChangeNotification'),
    RegExp(
        r'ScreenshotDetector|FlutterScreenshotDetector|screenshotCallback|ScreenshotController\.capture'),
    RegExp(
        r'ScreenProtector|FlutterScreenProtector|privacy_screen|ScreenProtect'),
    RegExp(r'userDidTakeScreenshotNotification|addBlurOverlay|BlurView\('),
  ];

  /// Copying to the clipboard is not protecting it: only the marking and
  /// clearing APIs count.
  static final List<RegExp> _clipboardProtection = <RegExp>[
    RegExp(
        r'EXTRA_IS_SENSITIVE|ClipDescription\.EXTRA_IS_SENSITIVE|setSensitive\('),
    RegExp(r'expirationDate|setItems\(|UIPasteboard\.general\.items'),
    RegExp(
        r'clearClipboard|secureClipboard|clipboardGuard|ClipboardManager\.setPrimaryClip'),
  ];

  @override
  Future<List<Finding>> run(ScanContext context) async {
    final textFiles = context.textFiles
        .where((file) =>
            _sourceExtensions.contains(file.extension) ||
            file.basename == 'AndroidManifest.xml')
        .toList(growable: false);
    final haystack = textFiles.map((file) => file.text).join('\n');

    if (!_sensitiveFlow.hasMatch(haystack)) {
      // Nothing to harden: an app with no session, no identity and no payment
      // gets no hardening lecture.
      context.skip(id, 'skip.noSensitiveFlow');
      return const <Finding>[];
    }

    final findings = <Finding>[];
    final anchor = _anchorFile(textFiles)?.relativePath;

    // ------------------------------------------------------------ pinning
    final pinningHits = _hits(_pinningEvidence, textFiles);
    final disabledHits = _hits(_pinningDisabled, textFiles);
    final androidPins = _androidPins(context);

    if (pinningHits.isEmpty) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PROTECT-NO_PINNING',
        messageKey: 'PROTECT.NO_PINNING',
        severity: severities['SA-PROTECT-NO_PINNING']!,
        masvs: 'MASVS-NETWORK-2',
        file: anchor,
        evidence: 'no pinning package, pin set or trust evaluation found',
        referenceUrl: 'https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/',
      ));
    }

    // A trust callback that accepts everything is critical on its own: it
    // disables certificate validation whether or not a pin sits on top of it.
    if (disabledHits.isNotEmpty) {
      final disabled = disabledHits.first;
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PROTECT-PINNING_DISABLED',
        messageKey: 'PROTECT.PINNING_DISABLED',
        severity: severities['SA-PROTECT-PINNING_DISABLED']!,
        masvs: 'MASVS-NETWORK-2',
        file: disabled.file.relativePath,
        line: disabled.line,
        params: <String, String>{'call': disabled.text},
        evidence: disabled.text,
        referenceUrl: 'https://mas.owasp.org/MASVS/controls/MASVS-NETWORK-2/',
      ));
    }

    for (final pinSet in androidPins) {
      if (pinSet.pinCount < 2) {
        findings.add(Finding(
          checkId: id,
          ruleId: 'SA-PROTECT-NO_BACKUP_PIN',
          messageKey: 'PROTECT.NO_BACKUP_PIN',
          severity: severities['SA-PROTECT-NO_BACKUP_PIN']!,
          masvs: 'MASVS-NETWORK-2',
          file: pinSet.file.relativePath,
          line: pinSet.line,
          params: <String, String>{'count': '${pinSet.pinCount}'},
          evidence: 'pin-set with ${pinSet.pinCount} pin(s)',
          referenceUrl:
              'https://developer.android.com/privacy-and-security/security-config#CertificatePinning',
        ));
      }
      final expiry = pinSet.expiry;
      if (expiry != null && expiry.isBefore(context.now)) {
        findings.add(Finding(
          checkId: id,
          ruleId: 'SA-PROTECT-PIN_EXPIRED',
          messageKey: 'PROTECT.PIN_EXPIRED',
          severity: severities['SA-PROTECT-PIN_EXPIRED']!,
          masvs: 'MASVS-NETWORK-2',
          file: pinSet.file.relativePath,
          line: pinSet.line,
          params: <String, String>{'date': _formatDate(expiry)},
          evidence: 'pin-set expiration="${pinSet.expiryRaw}"',
          referenceUrl:
              'https://developer.android.com/privacy-and-security/security-config#CertificatePinning',
        ));
      }
    }

    // ------------------------------------------------------------- rooting
    if (_hits(_rootDetection, textFiles).isEmpty) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PROTECT-NO_ROOT_DETECTION',
        messageKey: 'PROTECT.NO_ROOT_DETECTION',
        severity: severities['SA-PROTECT-NO_ROOT_DETECTION']!,
        masvs: 'MASVS-RESILIENCE-1',
        file: anchor,
        evidence: 'no root or jailbreak detection found',
        referenceUrl:
            'https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-1/',
      ));
    }

    // ------------------------------------------------------ debugger, tamper
    if (_hits(_debuggerCheck, textFiles).isEmpty) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PROTECT-NO_DEBUGGER_CHECK',
        messageKey: 'PROTECT.NO_DEBUGGER_CHECK',
        severity: severities['SA-PROTECT-NO_DEBUGGER_CHECK']!,
        masvs: 'MASVS-RESILIENCE-4',
        file: anchor,
        evidence: 'no debugger attach check found',
        referenceUrl:
            'https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-4/',
      ));
    }
    if (_hits(_integrityCheck, textFiles).isEmpty) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PROTECT-NO_INTEGRITY',
        messageKey: 'PROTECT.NO_INTEGRITY',
        severity: severities['SA-PROTECT-NO_INTEGRITY']!,
        masvs: 'MASVS-RESILIENCE-4',
        file: anchor,
        evidence: 'no Play Integrity or App Attest call found',
        referenceUrl: 'https://developer.android.com/google/play/integrity',
      ));
    }

    // ---------------------------------------------------------------- vpn
    final vpnHits = _hits(_vpnDetection, textFiles);
    if (vpnHits.isEmpty) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PROTECT-NO_VPN_DETECTION',
        messageKey: 'PROTECT.NO_VPN_DETECTION',
        severity: severities['SA-PROTECT-NO_VPN_DETECTION']!,
        masvs: 'MASVS-RESILIENCE-1',
        file: anchor,
        evidence: 'no VPN detection found',
        referenceUrl:
            'https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-1/',
      ));
    }

    // --------------------------------------------- screen and clipboard
    // One rule for one protection: FLAG_SECURE on Android and isCaptured /
    // a screenshot observer on iOS both cover the screen, so a project with
    // either has the protection and gets no finding.
    final screenHits = <_Hit>[
      ..._hits(_flagSecure, textFiles),
      ..._hits(_screenshotProtection, textFiles),
    ];
    if (screenHits.isEmpty) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PROTECT-NO_SCREENSHOT_PROTECTION',
        messageKey: 'PROTECT.NO_SCREENSHOT_PROTECTION',
        severity: severities['SA-PROTECT-NO_SCREENSHOT_PROTECTION']!,
        masvs: 'MASVS-RESILIENCE-3',
        file: anchor,
        evidence: 'no FLAG_SECURE, isCaptured or screenshot observer found',
        referenceUrl:
            'https://developer.apple.com/documentation/uikit/uiscreen/iscaptured',
      ));
    }
    if (_hits(_clipboardProtection, textFiles).isEmpty) {
      findings.add(Finding(
        checkId: id,
        ruleId: 'SA-PROTECT-NO_CLIPBOARD_PROTECTION',
        messageKey: 'PROTECT.NO_CLIPBOARD_PROTECTION',
        severity: severities['SA-PROTECT-NO_CLIPBOARD_PROTECTION']!,
        masvs: 'MASVS-RESILIENCE-3',
        file: anchor,
        evidence: 'no clipboard handling found',
        referenceUrl:
            'https://mas.owasp.org/MASVS/controls/MASVS-RESILIENCE-3/',
      ));
    }

    // Say what was found, not only what was missing: a clean SA-PROTECT has to
    // be a visible statement, not the absence of rows.
    void record(String area, List<_Hit> hits, {String? noteKey}) {
      context.protection(ProtectionStatus(
        area: area,
        detected: hits.isNotEmpty,
        where: hits.isEmpty ? null : hits.first.file.relativePath,
        evidence: hits.isEmpty ? null : _clip(hits.first.text),
        noteKey: hits.isEmpty ? noteKey : null,
      ));
    }

    record('pinning', <_Hit>[
      ...pinningHits,
      if (androidPins.isNotEmpty)
        _Hit(
            file: androidPins.first.file,
            line: androidPins.first.line ?? 1,
            text: '<pin-set>'),
    ]);
    record('root', _hits(_rootDetection, textFiles));
    record('debugger', _hits(_debuggerCheck, textFiles));
    record('integrity', _hits(_integrityCheck, textFiles));
    record('screen', screenHits);
    record('clipboard', _hits(_clipboardProtection, textFiles));
    record('vpn', vpnHits);

    return findings;
  }

  static String _clip(String text) =>
      text.length > 80 ? '${text.substring(0, 79)}…' : text;

  /// Every pin-set in an Android network security config, with its pin count
  /// and its expiry.
  List<_PinSet> _androidPins(ScanContext context) {
    final out = <_PinSet>[];
    for (final file in context
        .basenameMatches(RegExp(r'^network_security_config.*\.xml$'))) {
      final XmlDocument document;
      try {
        document = XmlDocument.parse(file.text);
      } on XmlException {
        continue;
      }
      final lines = file.lines;
      for (final pinSet in document.findAllElements('pin-set')) {
        final pins = pinSet.findElements('pin').length;
        final expiryRaw = pinSet.getAttribute('expiration');
        out.add(_PinSet(
          file: file,
          pinCount: pins,
          expiryRaw: expiryRaw,
          expiry: expiryRaw == null ? null : DateTime.tryParse(expiryRaw),
          line: _lineOf(lines, '<pin-set'),
        ));
      }
    }
    return out;
  }

  /// The file a not-detected line may point at: a screen or a view that handles
  /// sensitive fields, never an arbitrary source file.
  ///
  /// A protection that was not found belongs to the project, not to
  /// `git_hooks/commitMessage.dart`. When nothing in the project looks like a
  /// sensitive screen, the finding carries no file at all and says the reason
  /// in its text.
  static final RegExp _sensitiveScreen = RegExp(
    r'(TextField|TextFormField|obscureText|SecureField|cardNumber|card_number|iban|balance|'
    r'signIn|logIn|password|passcode|session|transfer|payment|pay\s*\()',
    caseSensitive: false,
  );

  SourceFile? _anchorFile(List<SourceFile> files) {
    for (final file in files) {
      if (!const <String>[
        'dart',
        'kt',
        'java',
        'swift',
        'js',
        'ts',
        'tsx',
        'jsx'
      ].contains(file.extension)) {
        continue;
      }
      if (_sensitiveScreen.hasMatch(file.text)) return file;
    }
    return null;
  }

  List<_Hit> _hits(List<RegExp> patterns, List<SourceFile> files) {
    final hits = <_Hit>[];
    for (final file in files) {
      final lines = file.lines;
      for (var index = 0; index < lines.length; index++) {
        // An import proves the package is linked, not that its API is called:
        // point the evidence at the call site instead.
        if (lines[index].trimLeft().startsWith('import ')) continue;
        for (final pattern in patterns) {
          if (!pattern.hasMatch(lines[index])) continue;
          hits.add(
              _Hit(file: file, line: index + 1, text: lines[index].trim()));
          break;
        }
      }
    }
    return hits;
  }

  static int? _lineOf(List<String> lines, String needle) {
    for (var index = 0; index < lines.length; index++) {
      if (lines[index].contains(needle)) return index + 1;
    }
    return null;
  }

  static String _formatDate(DateTime date) =>
      '${date.year.toString().padLeft(4, '0')}-${date.month.toString().padLeft(2, '0')}-${date.day.toString().padLeft(2, '0')}';
}

class _Hit {
  const _Hit({required this.file, required this.line, required this.text});

  final SourceFile file;
  final int line;
  final String text;
}

class _PinSet {
  const _PinSet({
    required this.file,
    required this.pinCount,
    required this.expiryRaw,
    required this.expiry,
    required this.line,
  });

  final SourceFile file;
  final int pinCount;
  final String? expiryRaw;
  final DateTime? expiry;
  final int? line;
}
