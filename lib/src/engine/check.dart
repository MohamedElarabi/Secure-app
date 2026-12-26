import '../models/finding.dart';
import 'project.dart';
import 'scan_context.dart';

/// One category of static analysis.
abstract class Check {
  /// Stable id used in config, JSON and `secure_app checks`, e.g. `SA-SECRET`.
  String get id;

  /// Catalogue key for the human name.
  String get titleKey => 'check.$id.title';

  /// Rule ids this check can emit, used by `secure_app checks` and by muting.
  List<String> get ruleIds;

  /// Project types where this check has been exercised.
  Set<ProjectType> get supportedTypes;

  Future<List<Finding>> run(ScanContext context);

  bool supports(ProjectType type) => supportedTypes.contains(type);
}
