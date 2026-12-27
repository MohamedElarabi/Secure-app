import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

void main() {
  test('English and Arabic define the same keys', () {
    final missingInArabic =
        enStrings.keys.where((key) => !arStrings.containsKey(key)).toList();
    final missingInEnglish =
        arStrings.keys.where((key) => !enStrings.containsKey(key)).toList();
    expect(missingInArabic, isEmpty,
        reason: 'missing in ar.dart: $missingInArabic');
    expect(missingInEnglish, isEmpty,
        reason: 'missing in en.dart: $missingInEnglish');
  });

  test('no string is empty', () {
    enStrings.forEach((key, value) {
      expect(value.trim(), isNotEmpty, reason: 'en $key');
    });
    arStrings.forEach((key, value) {
      expect(value.trim(), isNotEmpty, reason: 'ar $key');
    });
  });

  test('both languages use the same placeholders', () {
    for (final key in enStrings.keys) {
      final en = L10n.placeholders(enStrings[key]!);
      final ar = L10n.placeholders(arStrings[key]!);
      expect(ar, en, reason: 'placeholder mismatch for $key');
    }
  });

  test('every rule string has a title, a why and a fix', () {
    for (final key in enStrings.keys) {
      if (!key.endsWith('.title')) continue;
      final base = key.substring(0, key.length - '.title'.length);
      if (base.startsWith('ui.') ||
          base.startsWith('check.') ||
          base.startsWith('project.') ||
          base.startsWith('data.class.')) {
        continue;
      }
      expect(enStrings.containsKey('$base.why'), isTrue,
          reason: 'missing $base.why');
      expect(enStrings.containsKey('$base.fix'), isTrue,
          reason: 'missing $base.fix');
    }
  });

  test('every check has a title in both languages', () {
    for (final check in defaultChecks()) {
      expect(enStrings.containsKey(check.titleKey), isTrue, reason: check.id);
      expect(arStrings.containsKey(check.titleKey), isTrue, reason: check.id);
    }
  });

  test('every data class has a label in both languages', () {
    for (final spec in defaultDataClasses) {
      expect(enStrings.containsKey(spec.labelKey), isTrue, reason: spec.id);
      expect(arStrings.containsKey(spec.labelKey), isTrue, reason: spec.id);
    }
  });

  test('unknown keys fall back to the key itself', () {
    expect(L10n('en').t('nope.missing'), 'nope.missing');
  });

  test('language codes are normalized and validated', () {
    expect(L10n.tryCreate('AR')?.languageCode, 'ar');
    expect(L10n.tryCreate('ar-EG')?.languageCode, 'ar');
    expect(L10n.tryCreate('fr'), isNull);
    expect(L10n('ar').isRtl, isTrue);
    expect(L10n('en').isRtl, isFalse);
  });

  test('placeholders are substituted', () {
    final text = L10n('en').t('DEPS.VULNERABLE.title', <String, String>{
      'vulnId': 'GHSA-1',
      'package': 'http',
      'version': '0.13.0',
    });
    expect(text, 'GHSA-1 in http 0.13.0');
  });
}
