import 'dart:io';

import 'ar.dart';
import 'en.dart';

/// Looks up catalogued strings for one language.
///
/// Every user visible string lives in a keyed map: `en.dart`, `ar.dart`, and
/// any language a contributor adds. Missing keys fall back to English and then
/// to the key itself, so a half translated catalogue never crashes a report.
class L10n {
  L10n(this.languageCode);

  /// Language code this instance renders, e.g. `en` or `ar`.
  final String languageCode;

  static const String fallbackLanguage = 'en';

  static const List<String> supportedLanguages = <String>['en', 'ar'];

  static const Map<String, Map<String, String>> catalogs =
      <String, Map<String, String>>{
    'en': enStrings,
    'ar': arStrings,
  };

  /// Returns an [L10n] for [code], or null when the language is not shipped.
  static L10n? tryCreate(String? code) {
    if (code == null) return null;
    final normalized = code.trim().toLowerCase();
    if (normalized.isEmpty) return null;
    final short = normalized.split(RegExp('[-_]')).first;
    if (catalogs.containsKey(short)) return L10n(short);
    return null;
  }

  /// Picks a language from the environment, defaulting to English.
  static L10n fromEnvironment() {
    for (final name in <String>['LC_ALL', 'LC_MESSAGES', 'LANG']) {
      final value = Platform.environment[name];
      if (value == null || value.isEmpty) continue;
      final locale = value.split('.').first;
      final created = tryCreate(locale);
      if (created != null) return created;
    }
    return L10n(fallbackLanguage);
  }

  bool get isRtl => languageCode == 'ar';

  /// True when this language has its own entry for [key].
  bool has(String key) => catalogs[languageCode]?.containsKey(key) ?? false;

  /// Translated string for [key], with `{placeholders}` filled from [vars].
  String t(String key, [Map<String, String>? vars]) {
    final raw = catalogs[languageCode]?[key] ?? enStrings[key] ?? key;
    if (vars == null || vars.isEmpty) return raw;
    var out = raw;
    vars.forEach((name, value) {
      out = out.replaceAll('{$name}', value);
    });
    return out;
  }

  /// Placeholder names used by a catalogued string, e.g. `{package}`.
  static Set<String> placeholders(String raw) {
    final found = <String>{};
    for (final match in RegExp(r'\{([a-zA-Z0-9_]+)\}').allMatches(raw)) {
      found.add(match.group(1)!);
    }
    return found;
  }
}
