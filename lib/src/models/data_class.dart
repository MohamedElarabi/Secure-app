/// A class of sensitive data the scanner looks for, e.g. a card number.
///
/// Detection is identifier driven: the field or parameter *name* must look like
/// one of [names], and optionally the *value* must match [pattern]. Teams add
/// their own classes and regexes in `secure_app.yaml` because every fintech
/// names these fields differently.
class DataClassSpec {
  const DataClassSpec({
    required this.id,
    required this.category,
    required this.names,
    this.pattern,
    this.valuePattern,
  });

  /// Stable id, also the i18n key suffix: `data.class.<id>`.
  final String id;

  /// `identity`, `financial`, `credential` or a team defined category.
  final String category;

  /// Field, parameter or property names that carry this class.
  final List<String> names;

  /// Optional regex the surrounding text must match (identifier context).
  final String? pattern;

  /// Optional regex the value itself must match, e.g. a Luhn checked PAN.
  final String? valuePattern;

  String get labelKey => 'data.class.$id';

  bool matchesIdentifier(String text) {
    final haystack = normalize(text);
    for (final name in names) {
      final needle = normalize(name);
      if (needle.isEmpty) continue;
      if (haystack.contains(needle)) return true;
    }
    final extra = pattern;
    if (extra != null) {
      try {
        if (RegExp(extra, caseSensitive: false).hasMatch(text)) return true;
      } on FormatException {
        return false;
      }
    }
    return false;
  }

  /// True when [candidate] is this class, e.g. `accessToken` for `token`.
  ///
  /// Used instead of substring matching so `id` does not match `user_id`.
  bool matchesCandidate(String candidate) {
    final value = normalize(candidate);
    if (value.length < 2) return false;
    for (final name in names) {
      final needle = normalize(name);
      if (needle.isEmpty) continue;
      if (value == needle) return true;
      if (needle.length >= 5 &&
          (value.endsWith(needle) || value.startsWith(needle))) {
        return true;
      }
    }
    return false;
  }

  bool matchesValue(String text) {
    final value = valuePattern;
    if (value == null) return false;
    try {
      return RegExp(value).hasMatch(text);
    } on FormatException {
      return false;
    }
  }

  /// Lowercases and drops separators so `card_number`, `cardNumber` and
  /// `card-number` all match the same name.
  static String normalize(String text) =>
      text.toLowerCase().replaceAll(RegExp(r'[_\-\s]'), '');

  DataClassSpec copyWith(
          {String? category,
          List<String>? names,
          String? pattern,
          String? valuePattern}) =>
      DataClassSpec(
        id: id,
        category: category ?? this.category,
        names: names ?? this.names,
        pattern: pattern ?? this.pattern,
        valuePattern: valuePattern ?? this.valuePattern,
      );
}

/// Card numbers are only reported when they pass the Luhn check, which keeps
/// order ids and timestamps out of the report.
bool passesLuhn(String digits) {
  final cleaned = digits.replaceAll(RegExp('[^0-9]'), '');
  if (cleaned.length < 13 || cleaned.length > 19) return false;
  var sum = 0;
  var double = false;
  for (var index = cleaned.length - 1; index >= 0; index--) {
    var value = cleaned.codeUnitAt(index) - 48;
    if (value < 0 || value > 9) return false;
    if (double) {
      value *= 2;
      if (value > 9) value -= 9;
    }
    sum += value;
    double = !double;
  }
  return sum % 10 == 0;
}

/// The built in data classes. Order matters only for reporting stability.
const List<DataClassSpec> defaultDataClasses = <DataClassSpec>[
  DataClassSpec(
    id: 'national_id',
    category: 'identity',
    names: <String>[
      'national_id',
      'nationalid',
      'national_number',
      'nid',
      'ssn',
      'cnic',
      'aadhaar'
    ],
    valuePattern: r'\b\d{14}\b',
  ),
  DataClassSpec(
    id: 'phone_number',
    category: 'identity',
    names: <String>[
      'phone',
      'phone_number',
      'mobile',
      'msisdn',
      'msdn',
      'telephone'
    ],
  ),
  DataClassSpec(
    id: 'email',
    category: 'identity',
    names: <String>['email', 'e_mail', 'mail_address'],
    valuePattern: r'[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}',
  ),
  DataClassSpec(
    id: 'user_id',
    category: 'identity',
    names: <String>[
      'user_id',
      'userid',
      'uid',
      'customer_id',
      'customerid',
      'account_id',
      'accountid'
    ],
  ),
  DataClassSpec(
    id: 'device_id',
    category: 'identity',
    names: <String>[
      'device_id',
      'deviceid',
      'android_id',
      'idfv',
      'idfa',
      'advertising_id'
    ],
  ),
  DataClassSpec(
    id: 'imei',
    category: 'identity',
    names: <String>['imei', 'meid'],
    valuePattern: r'\b\d{15}\b',
  ),
  DataClassSpec(
    id: 'card_pan',
    category: 'financial',
    names: <String>[
      'card_number',
      'cardnumber',
      'card_no',
      'pan',
      'cc_number',
      'credit_card',
      'debit_card'
    ],
    valuePattern: r'\b(?:[0-9][ -]?){13,19}\b',
  ),
  DataClassSpec(
    id: 'cvv',
    category: 'financial',
    names: <String>['cvv', 'cvc', 'cv2', 'security_code'],
  ),
  DataClassSpec(
    id: 'iban',
    category: 'financial',
    names: <String>['iban', 'bank_account', 'account_iban'],
    valuePattern: r'\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b',
  ),
  DataClassSpec(
    id: 'account_number',
    category: 'financial',
    names: <String>[
      'account_number',
      'accountnumber',
      'acct_no',
      'bank_account_number'
    ],
  ),
  DataClassSpec(
    id: 'amount',
    category: 'financial',
    names: <String>[
      'amount',
      'transfer_amount',
      'transaction_amount',
      'value',
      'total'
    ],
  ),
  DataClassSpec(
    id: 'transaction_ref',
    category: 'financial',
    names: <String>[
      'transaction_id',
      'transactionid',
      'txn_id',
      'txn_ref',
      'transaction_ref',
      'reference_number'
    ],
  ),
  DataClassSpec(
    id: 'wallet_balance',
    category: 'financial',
    names: <String>['wallet_balance', 'balance', 'available_balance'],
  ),
  DataClassSpec(
    id: 'otp',
    category: 'credential',
    names: <String>[
      'otp',
      'one_time_password',
      'verification_code',
      'sms_code',
      'code'
    ],
  ),
  DataClassSpec(
    id: 'pin',
    category: 'credential',
    names: <String>['pin', 'pin_code', 'passcode', 'm_pin'],
  ),
  DataClassSpec(
    id: 'password',
    category: 'credential',
    names: <String>['password', 'passwd', 'pwd', 'passphrase'],
  ),
  DataClassSpec(
    id: 'token',
    category: 'credential',
    names: <String>[
      'token',
      'access_token',
      'refresh_token',
      'id_token',
      'auth_token',
      'session_id',
      'sessionid',
      'api_key',
      'apikey',
      'secret',
      'authorization',
      'bearer',
    ],
  ),
];
