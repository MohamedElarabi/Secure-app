/// Which bytes a pin is a digest of.
///
/// Pinning compares the SHA-256 of the SubjectPublicKeyInfo (SPKI) in most
/// implementations, because the SPKI survives a certificate reissue for the
/// same key. Some apps hash the whole certificate instead, which breaks on
/// every renewal. Both are real, so the check has to know which one it is
/// looking at before it calls anything a mismatch.
enum PinDigestMode {
  spki('spki', 'SHA-256 of the SubjectPublicKeyInfo'),
  certificate('certificate', 'SHA-256 of the whole certificate'),
  unknown('unknown', 'either digest');

  const PinDigestMode(this.id, this.label);

  final String id;
  final String label;
}

/// One pin value, normalized for comparison.
class Pin {
  Pin({required this.raw, this.mode = PinDigestMode.unknown})
      : value = normalizePinValue(raw);

  /// The value as written in the project.
  final String raw;

  /// Lowercase hex (64 characters) or base64 without padding.
  final String value;

  final PinDigestMode mode;

  bool get isHex => RegExp(r'^[0-9a-f]{64}$').hasMatch(value);

  Map<String, Object?> toJson() => <String, Object?>{
        'value': value,
        'mode': mode.id,
      };
}

/// Strips the shapes people write pins in down to a comparable value:
/// `sha256/BASE64=`, `AA:BB:...` hex, uppercase hex, quoted strings.
String normalizePinValue(String raw) {
  var value = raw.trim().replaceAll(RegExp(r'''^['"]|['"]$'''), '');
  final lower = value.toLowerCase();
  if (lower.startsWith('sha256/')) value = value.substring('sha256/'.length);
  value = value.replaceAll(':', '').replaceAll(RegExp(r'\s'), '');
  if (RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(value)) return value.toLowerCase();
  return value.replaceAll(RegExp(r'=+$'), '');
}

/// True for a string that can only be a certificate digest.
bool looksLikePin(String value) {
  final normalized = normalizePinValue(value);
  if (RegExp(r'^[0-9a-f]{64}$').hasMatch(normalized)) return true;
  return RegExp(r'^[A-Za-z0-9+/]{43}$').hasMatch(normalized);
}

/// One place a project declares pins for one host.
class PinTarget {
  PinTarget({
    required this.host,
    required this.port,
    required this.pins,
    required this.file,
    this.line,
    this.origin = 'project',
  });

  final String host;
  final int port;
  final List<Pin> pins;
  final String file;
  final int? line;

  /// `project`, `config` (secure_app.yaml) or `cli` (--pin).
  final String origin;

  String get endpoint => port == 443 ? host : '$host:$port';

  String get key => '$host:$port';
}

/// Why a pin declaration could not be turned into a verifiable target.
class UnverifiedPins {
  const UnverifiedPins({required this.file, required this.reason, this.line});

  final String file;
  final String reason;
  final int? line;
}

/// Everything the project says about pins: what can be checked, and what
/// cannot, with a reason for each.
class PinExtraction {
  const PinExtraction({
    required this.targets,
    required this.unverified,
    this.baseConfigPins = const <Pin>[],
    this.baseConfigFile,
    this.baseConfigLine,
  });

  final List<PinTarget> targets;
  final List<UnverifiedPins> unverified;

  /// Pins from an Android `<base-config>`, which apply to every host.
  final List<Pin> baseConfigPins;
  final String? baseConfigFile;
  final int? baseConfigLine;

  bool get isEmpty =>
      targets.isEmpty && unverified.isEmpty && baseConfigPins.isEmpty;
}
