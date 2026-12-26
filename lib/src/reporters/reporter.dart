import '../i18n/strings.dart';
import '../models/scan_result.dart';

/// Renders a scan result in one output format.
abstract class Reporter {
  String render(ScanResult result, L10n l10n);
}
