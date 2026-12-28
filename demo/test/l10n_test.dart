import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app_demo/l10n.dart';

void main() {
  test('both languages carry exactly the same keys', () {
    final en = DemoStrings.english.keys.toSet();
    final ar = DemoStrings.arabic.keys.toSet();
    expect(ar.difference(en), isEmpty, reason: 'Arabic keys with no English');
    expect(en.difference(ar), isEmpty, reason: 'English keys with no Arabic');
    expect(en, isNotEmpty);
  });

  test('no string is left empty in either language', () {
    for (final language in DemoLanguage.values) {
      final strings = DemoStrings(language);
      for (final key in DemoStrings.english.keys) {
        expect(strings(key).trim(), isNotEmpty, reason: '$key in $language');
      }
    }
  });

  test('Arabic is not a copy of the English text', () {
    const en = DemoStrings(DemoLanguage.en);
    const ar = DemoStrings(DemoLanguage.ar);
    final same =
        DemoStrings.english.keys.where((key) => en(key) == ar(key)).toSet();
    // Only the technical names and the app title may read the same in both.
    expect(same, <String>{'app.title', 'sensitive.cardValue', 'card.cvv'});
  });

  test('a missing key falls back to the key itself, never to silence', () {
    expect(
        const DemoStrings(DemoLanguage.ar)('nope.not.here'), 'nope.not.here');
  });

  test('the language decides the direction', () {
    expect(const DemoStrings(DemoLanguage.en).direction, TextDirection.ltr);
    expect(const DemoStrings(DemoLanguage.ar).direction, TextDirection.rtl);
  });

  test('a locale picks the language, and anything unknown is English', () {
    expect(DemoLanguage.fromCode('ar'), DemoLanguage.ar);
    expect(DemoLanguage.fromCode('ar_EG'), DemoLanguage.ar);
    expect(DemoLanguage.fromCode('en'), DemoLanguage.en);
    expect(DemoLanguage.fromCode('fr'), DemoLanguage.en);
    expect(DemoLanguage.fromCode(null), DemoLanguage.en);
  });
}
