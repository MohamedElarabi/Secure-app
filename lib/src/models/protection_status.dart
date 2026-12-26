/// What the hardening check concluded about one protection area.
///
/// The scan prints one of these per area even when nothing was found, so a
/// clean SA-PROTECT reads as "these protections were detected", never as
/// silence the reader has to interpret.
class ProtectionStatus {
  const ProtectionStatus({
    required this.area,
    required this.detected,
    this.where,
    this.evidence,
    this.noteKey,
  });

  /// Area id: `pinning`, `root`, `debugger`, `integrity`, `screen`, `clipboard`.
  final String area;

  final bool detected;

  /// File the evidence came from, when it was detected.
  final String? where;

  /// Short language neutral evidence, e.g. `<pin-set> in network_security_config.xml`.
  final String? evidence;

  /// Why it is not detected, when it is not.
  final String? noteKey;

  Map<String, Object?> toJson() => <String, Object?>{
        'area': area,
        'detected': detected,
        if (where != null) 'file': where,
        if (evidence != null) 'evidence': evidence,
      };
}
