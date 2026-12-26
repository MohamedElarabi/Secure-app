/// Redaction helpers for logs, URLs, headers and bodies.
///
/// This library is the one implementation of "do not print that value": the
/// scanner uses it for its own evidence, and an app can use it to keep tokens
/// and personal data out of its logs. No dependencies, no Flutter, no dart:io.
///
/// ```dart
/// final redactor = Redactor();
/// redactor.redactUrl(Uri.parse('https://api.test/v1?token=abc&id=7'));
/// // https://api.test/v1?token=********&id=7
/// ```
library;

import 'dart:convert';

/// How a value is replaced once it is known to be sensitive.
abstract class Mask {
  const Mask();

  String apply(String value);

  /// Replaces the whole value. The default: it leaks neither the value nor its
  /// length.
  static const Mask full = _FullMask();

  /// Keeps the last [count] characters, for the cases where the tail is what
  /// makes a support ticket actionable. Never use it for a password or an OTP.
  static Mask keepLast(int count) => _KeepLastMask(count);

  /// Keeps a short head and tail, the shape the scanner uses for evidence: it
  /// is enough to recognise which secret a finding is about, and never enough
  /// to use it.
  static Mask keepEnds({int prefix = 4, int suffix = 4}) => _KeepEndsMask(prefix, suffix);
}

class _FullMask extends Mask {
  const _FullMask();

  @override
  String apply(String value) => value.isEmpty ? '' : '*' * 8;
}

class _KeepLastMask extends Mask {
  const _KeepLastMask(this.count);

  final int count;

  @override
  String apply(String value) {
    if (value.isEmpty) return '';
    if (count <= 0) return '*' * 8;
    if (value.length <= count) return '*' * 8;
    return '${'*' * 4}${value.substring(value.length - count)}';
  }
}

class _KeepEndsMask extends Mask {
  const _KeepEndsMask(this.prefix, this.suffix);

  final int prefix;
  final int suffix;

  @override
  String apply(String value) {
    if (value.isEmpty) return '';
    if (value.length <= prefix + suffix) {
      if (value.length <= 2) return '*' * value.length;
      return '${value.substring(0, 1)}${'*' * (value.length - 1)}';
    }
    final head = value.substring(0, prefix);
    final tail = value.substring(value.length - suffix);
    return '$head${'*' * 8}$tail';
  }
}

/// Masks values that are sensitive by key, and values that are sensitive by
/// their own shape (card numbers, national ids, tokens).
class Redactor {
  Redactor({
    Iterable<String>? sensitiveKeys,
    Mask? mask,
    this.maskPatterns = true,
  })  : _keys = <String>{
          for (final key in sensitiveKeys ?? defaultSensitiveKeys) _normalizeKey(key),
        },
        mask = mask ?? Mask.full;

  /// Field and header names that always hold something private.
  static const List<String> defaultSensitiveKeys = <String>[
    'authorization',
    'token',
    'access_token',
    'refresh_token',
    'cookie',
    'session',
    'api_key',
    'secret',
    'password',
    'otp',
    'pin',
    'cvv',
    'pan',
    'card',
    'iban',
    'account',
    'msisdn',
    'phone',
    'national_id',
    'email',
  ];

  /// The redactor the scanner uses for its own output.
  static final Redactor standard = Redactor();

  /// A redactor that keeps the last [count] characters of each value.
  static Redactor keepLast(int count) => Redactor(mask: Mask.keepLast(count));

  final Mask mask;

  /// Also mask values that look like a card number, an IBAN, an Egyptian phone
  /// or national id, an email or a bearer token, whatever the key says.
  final bool maskPatterns;

  final Set<String> _keys;

  /// True when [key] names something private. Matching ignores case and the
  /// difference between `api_key`, `apiKey` and `API-KEY`.
  bool isSensitiveKey(String key) {
    final normalized = _normalizeKey(key);
    if (normalized.isEmpty) return false;
    if (_keys.contains(normalized)) return true;
    for (final known in _keys) {
      if (normalized.endsWith(known) || normalized.startsWith(known)) return true;
    }
    return false;
  }

  /// Redacts the query string, the user info and, when it looks sensitive, the
  /// path of [uri].
  String redactUrl(Uri uri) {
    final params = <String, List<String>>{};
    uri.queryParametersAll.forEach((key, values) {
      params[key] = isSensitiveKey(key)
          ? values.map((value) => mask.apply(value)).toList(growable: false)
          : values.map(redactText).toList(growable: false);
    });
    final userInfo = uri.userInfo.isEmpty
        ? uri.userInfo
        : uri.userInfo.split(':').map((part) => part.isEmpty ? part : mask.apply(part)).join(':');
    final path = maskPatterns ? redactText(uri.path) : uri.path;
    return Uri(
      scheme: uri.scheme,
      userInfo: userInfo,
      host: uri.host,
      port: uri.hasPort ? uri.port : null,
      path: path,
      queryParameters: params.isEmpty ? null : params,
      fragment: uri.fragment.isEmpty ? null : redactText(uri.fragment),
    ).toString();
  }

  /// Redacts the values of sensitive headers, whatever the header case.
  Map<String, String> redactHeaders(Map<String, String> headers) => <String, String>{
        for (final entry in headers.entries)
          entry.key: isSensitiveKey(entry.key) ? mask.apply(entry.value) : redactText(entry.value),
      };

  /// Redacts a request or response body: JSON, form encoded, or plain text.
  String redactBody(String body) {
    final trimmed = body.trim();
    if (trimmed.isEmpty) return body;
    if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
      try {
        final decoded = jsonDecode(trimmed);
        return jsonEncode(redactValue(decoded));
      } on FormatException {
        // Not JSON after all: fall through to text.
      }
    }
    if (_looksFormEncoded(trimmed)) return redactForm(trimmed);
    return redactText(body);
  }

  /// Redacts `a=1&b=2` bodies.
  String redactForm(String body) {
    final pairs = body.split('&');
    final out = <String>[];
    for (final pair in pairs) {
      final index = pair.indexOf('=');
      if (index <= 0) {
        out.add(redactText(pair));
        continue;
      }
      final key = pair.substring(0, index);
      final value = Uri.decodeQueryComponent(pair.substring(index + 1));
      out.add('$key=${isSensitiveKey(key) ? mask.apply(value) : redactText(value)}');
    }
    return out.join('&');
  }

  /// Walks a decoded JSON value, masking by key and by pattern.
  Object? redactValue(Object? value, {String? key}) {
    if (value == null) return null;
    if (key != null && isSensitiveKey(key)) {
      return mask.apply(value is String ? value : value.toString());
    }
    if (value is Map) {
      return <String, Object?>{
        for (final entry in value.entries)
          entry.key.toString(): redactValue(entry.value, key: entry.key.toString()),
      };
    }
    if (value is List) {
      return <Object?>[for (final item in value) redactValue(item)];
    }
    if (value is String) return redactText(value);
    return value;
  }

  /// Masks anything in [text] that looks like a credential or personal data.
  String redactText(String text) {
    if (!maskPatterns || text.isEmpty) return text;
    var out = text;
    for (final pattern in _patterns) {
      out = out.replaceAllMapped(pattern.pattern, (match) {
        final value = match.group(0)!;
        if (pattern.validator != null && !pattern.validator!(value)) return value;
        return mask.apply(value);
      });
    }
    return out;
  }

  /// True when [value] is a card number that passes the Luhn check.
  static bool passesLuhn(String value) {
    final digits = value.replaceAll(RegExp(r'[^0-9]'), '');
    if (digits.length < 12 || digits.length > 19) return false;
    var sum = 0;
    var double = false;
    for (var index = digits.length - 1; index >= 0; index--) {
      var digit = digits.codeUnitAt(index) - 48;
      if (double) {
        digit *= 2;
        if (digit > 9) digit -= 9;
      }
      sum += digit;
      double = !double;
    }
    return sum % 10 == 0;
  }

  /// True for the 14 digit Egyptian national id: century digit, a real date,
  /// and a governorate code in range.
  static bool looksEgyptianNationalId(String value) {
    final digits = value.replaceAll(RegExp(r'[^0-9]'), '');
    if (digits.length != 14) return false;
    final century = digits[0];
    if (century != '2' && century != '3') return false;
    final year = int.parse(digits.substring(1, 3));
    final month = int.parse(digits.substring(3, 5));
    final day = int.parse(digits.substring(5, 7));
    if (month < 1 || month > 12) return false;
    if (day < 1 || day > 31) return false;
    final governorate = int.parse(digits.substring(7, 9));
    if (governorate < 1 || governorate > 35) return false;
    final fullYear = century == '2' ? 1900 + year : 2000 + year;
    final date = DateTime(fullYear, month, day);
    return date.year == fullYear && date.month == month && date.day == day;
  }

  static bool _looksFormEncoded(String text) {
    if (!text.contains('=')) return false;
    if (text.contains('\n') || text.contains(' ')) return false;
    return RegExp(r'^[^=&]+=[^&]*(&[^=&]+=[^&]*)*$').hasMatch(text);
  }

  static String _normalizeKey(String key) => key.toLowerCase().replaceAll(RegExp(r'[^a-z0-9]'), '');
}

class _Pattern {
  const _Pattern(this.pattern, {this.validator});

  final RegExp pattern;
  final bool Function(String)? validator;
}

/// Order matters: a bearer token is masked before the generic patterns can
/// split it, and a card number is masked only when it passes Luhn.
final List<_Pattern> _patterns = <_Pattern>[
  _Pattern(RegExp(r'eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}')),
  _Pattern(RegExp(r'\b(?:AKIA|ASIA)[0-9A-Z]{16}\b')),
  _Pattern(RegExp(r'\bsk_live_[0-9A-Za-z]{8,}\b')),
  _Pattern(RegExp(r'\bgh[pousr]_[0-9A-Za-z]{20,}\b')),
  _Pattern(RegExp(r'\bxox[abprs]-[0-9A-Za-z-]{10,}\b')),
  _Pattern(RegExp(r'\bAIza[0-9A-Za-z_-]{20,}\b')),
  _Pattern(RegExp(r'(?<=Bearer )[A-Za-z0-9._~+/=-]{8,}')),
  _Pattern(RegExp(r'(?<=Basic )[A-Za-z0-9+/=]{8,}')),
  _Pattern(
    RegExp(r'\b[0-9][0-9 -]{11,21}[0-9]\b'),
    validator: Redactor.passesLuhn,
  ),
  _Pattern(RegExp(r'\b[A-Z]{2}[0-9]{2}[A-Z0-9]{10,28}\b')),
  // The national id comes before the phone rule: a 14 digit id can contain an
  // 11 digit run that looks like a mobile number.
  _Pattern(
    RegExp(r'\b[23][0-9]{13}\b'),
    validator: Redactor.looksEgyptianNationalId,
  ),
  _Pattern(RegExp(r'(?<![0-9])(?:\+20|0020|0)1[0125][0-9]{8}(?![0-9])')),
  _Pattern(RegExp(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+')),
  // key=value inside free text, which is how a log line usually leaks: the
  // value is masked and the key stays readable.
  _Pattern(
    RegExp(
      "(?<=[\\s\"'{,(])(token|access_token|refresh_token|password|passwd|secret|api[_-]?key|apikey|session|cookie|otp|pin|cvv|iban|msisdn|phone|national_id|email|authorization)=([^\\s&,\"'}]+)",
      caseSensitive: false,
    ),
  ),
];
