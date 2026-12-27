import 'dart:convert';

import 'package:secure_app/secure_app.dart';
import 'package:test/test.dart';

void main() {
  final redactor = Redactor();

  group('JSON bodies', () {
    test('masks sensitive keys at any depth', () {
      final body = jsonEncode(<String, Object?>{
        'user': <String, Object?>{
          'email': 'mohamed@example.test',
          'name': 'Mohamed',
          'profile': <String, Object?>{'national_id': '29801011234567'},
        },
        'access_token': 'abc123def456',
        'order': <String, Object?>{'id': 'ORD-9931', 'amount': 1250.75},
      });
      final out = jsonDecode(redactor.redactBody(body)) as Map<String, dynamic>;
      final user = out['user'] as Map<String, dynamic>;
      final profile = user['profile'] as Map<String, dynamic>;
      expect(user['email'], '********');
      expect(user['name'], 'Mohamed');
      expect(profile['national_id'], '********');
      expect(out['access_token'], '********');
      expect((out['order'] as Map<String, dynamic>)['id'], 'ORD-9931');
      expect((out['order'] as Map<String, dynamic>)['amount'], 1250.75);
    });

    test('masks a sensitive value that is not a string', () {
      final out =
          jsonDecode(redactor.redactBody('{"otp": 483920, "cvv": "737"}'))
              as Map<String, dynamic>;
      expect(out['otp'], '********');
      expect(out['cvv'], '********');
    });

    test('masks patterns inside values whose key is not sensitive', () {
      final out = jsonDecode(redactor.redactBody(
        '{"note": "card 4111 1111 1111 1111 declined", "when": "2026-12-26T14:10:00Z"}',
      )) as Map<String, dynamic>;
      expect(out['note'], isNot(contains('4111')));
      expect(out['when'], '2026-12-26T14:10:00Z');
    });

    test('a malformed body falls back to text masking instead of throwing', () {
      expect(() => redactor.redactBody('{"token": "abc"'), returnsNormally);
    });
  });

  group('Headers', () {
    test('matching ignores case and separators', () {
      final out = redactor.redactHeaders(<String, String>{
        'Authorization':
            'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl',
        'X-Api-Key': 'AIzaSyB9xQ2mK7pLr4TvW8nZc3FdGh1Jk6MnO0S',
        'content-type': 'application/json',
        'X-Request-Id': 'req_9931',
      });
      expect(out['Authorization'], isNot(contains('eyJ')));
      expect(out['X-Api-Key'], '********');
      expect(out['content-type'], 'application/json');
      expect(out['X-Request-Id'], 'req_9931');
    });

    test('a set cookie is masked whole', () {
      final out = redactor
          .redactHeaders(<String, String>{'set-cookie': 'sid=abc123; Path=/'});
      expect(out['set-cookie'], '********');
    });
  });

  group('URLs and query strings', () {
    test('masks sensitive query parameters and keeps the rest', () {
      final out = redactor.redactUrl(Uri.parse(
        'https://api.example.test/v1/orders?access_token=abc123&page=2&email=mohamed%40example.test',
      ));
      expect(out, contains('access_token=%2A%2A%2A%2A%2A%2A%2A%2A'));
      expect(out, contains('page=2'));
      expect(out, isNot(contains('mohamed@example.test')));
    });

    test('masks user info', () {
      final out = redactor
          .redactUrl(Uri.parse('https://user:sup3rs3cret@api.example.test/v1'));
      expect(out, isNot(contains('sup3rs3cret')));
    });
  });

  group('Form bodies', () {
    test('masks by key and leaves ordinary fields alone', () {
      final out = redactor
          .redactForm('user=mohamed&password=Sup3rS3cret&otp=483920&page=2');
      expect(out, contains('password=********'));
      expect(out, contains('otp=********'));
      expect(out, contains('page=2'));
      expect(out, isNot(contains('Sup3rS3cret')));
    });

    test('a form body is recognised and redacted as a form', () {
      final out =
          redactor.redactBody('grant_type=password&refresh_token=abc123');
      expect(out, contains('refresh_token=********'));
      expect(out, contains('grant_type=password'));
    });
  });

  group('Patterns, not just keys', () {
    test('a card number that passes Luhn is masked', () {
      expect(redactor.redactText('4111111111111111'), isNot(contains('4111')));
      expect(
          redactor.redactText('4111 1111 1111 1111'), isNot(contains('1111')));
    });

    test('an IBAN is masked', () {
      expect(redactor.redactText('EG380019000500000000263180002'), '********');
    });

    test('an Egyptian mobile number is masked', () {
      expect(redactor.redactText('call 01029124239 now'), contains('********'));
      expect(redactor.redactText('+201029124239'), '********');
    });

    test('a 14 digit national id is masked', () {
      expect(redactor.redactText('29801011234567'), '********');
    });

    test('an email is masked', () {
      expect(redactor.redactText('mohamed@example.test'), '********');
    });

    test('a bearer token keeps the scheme and loses the token', () {
      final out =
          redactor.redactText('Authorization: Bearer abc123def456ghi789');
      expect(out, contains('Bearer'));
      expect(out, isNot(contains('abc123def456ghi789')));
    });
  });

  group('No false positives on ordinary values', () {
    test('timestamps, order ids, uuids and amounts survive', () {
      const values = <String>[
        '2026-12-26T14:10:55Z',
        '1766754655',
        'ORD-9931',
        'ORDER_20261226_0001',
        '3f8c2b1e-9a4d-4c7b-8e2f-1a2b3c4d5e6f',
        '1250.75',
        '12/26/2026',
        '2026-12-26',
        '0000',
      ];
      for (final value in values) {
        expect(redactor.redactText(value), value, reason: value);
      }
    });

    test('a 16 digit number that fails Luhn is left alone', () {
      expect(redactor.redactText('1234567890123456'), '1234567890123456');
    });

    test('an ordinary phrase is untouched', () {
      const text =
          'checkout started for order ORD-9931 at 2026-12-26T14:10:55Z';
      expect(redactor.redactText(text), text);
    });
  });

  group('Masks', () {
    test('the default mask hides the value and its length', () {
      expect(Mask.full.apply('abc'), '********');
      expect(Mask.full.apply('a-much-longer-value'), '********');
    });

    test('keepLast keeps the tail for support tickets', () {
      final redactor = Redactor.keepLast(4);
      expect(redactor.redactText('card 4111111111111111'), contains('1111'));
      expect(
          redactor.redactHeaders(
              <String, String>{'x-api-key': 'abcdefghijklmnop'})['x-api-key'],
          '****mnop');
    });

    test('a custom key list replaces the defaults', () {
      final custom = Redactor(sensitiveKeys: <String>['iban']);
      expect(custom.isSensitiveKey('iban'), isTrue);
      expect(custom.isSensitiveKey('authorization'), isFalse);
    });
  });

  group('The scanner uses the same redactor', () {
    test('finding evidence never prints the secret in full', () {
      final evidence = maskSecret('AKIAZ7Q2XK4M9PLR3TUV');
      expect(evidence, 'AKIA********3TUV');
      expect(evidence, isNot(contains('Z7Q2XK4M9PLR3')));
    });

    test('code evidence masks a card number and an email on the same line', () {
      final evidence =
          Redact.code("log('pay 4111111111111111 for mohamed@example.test');");
      expect(evidence, isNot(contains('4111111111111111')));
      expect(evidence, isNot(contains('mohamed@example.test')));
    });

    test('Redact.code goes through the shipped Redactor', () {
      expect(Redact.redactor.mask, isA<Mask>());
      expect(Redact.code('token 01029124239'), contains('********'));
    });
  });

  group('Credential shapes added in 0.3.0', () {
    test('a PEM private key block is masked whole, header and footer included',
        () {
      const pem = '-----BEGIN RSA PRIVATE KEY-----\n'
          'MIIEowIBAAKCAQEAw7Vt9x2mQk1sLp4rTb8nYc3fHd6jZg0aVe5uXi7oPq2Rs9tUv\n'
          'Wx1yZ3aB4cD5eF6gH7iJ8kL9mN0oP1qR2sT3uV4wX5yZ6aB7cD8eF9gH0iJ1kL\n'
          '-----END RSA PRIVATE KEY-----';
      final out = redactor.redactText('key loaded:\n$pem\nready');
      expect(out, isNot(contains('MIIEowIBAAKCAQEA')));
      expect(out, isNot(contains('BEGIN RSA PRIVATE KEY')));
      expect(out, contains('key loaded:'));
      expect(out, contains('ready'));
    });

    test('an OpenSSH private key is masked too', () {
      const pem =
          '-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAA\n-----END OPENSSH PRIVATE KEY-----';
      expect(redactor.redactText(pem), isNot(contains('b3BlbnNzaC1rZXktdjE')));
    });

    test('international numbers with spaces, dots, dashes and parentheses', () {
      for (final number in <String>[
        '+1 (555) 010-9999',
        '+44 20 7946 0958',
        '+49.30.1234567',
        '+201029124239',
      ]) {
        expect(redactor.redactText('call $number now'), isNot(contains(number)),
            reason: number);
      }
    });

    test('the Egyptian local form still matches after the international rule',
        () {
      expect(redactor.redactText('01029124239'), '********');
      expect(redactor.redactText('00201029124239'), '********');
    });

    test('vendor tokens added in 0.3.0', () {
      final samples = <String, String>{
        'openai': 'sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz012345',
        'openai short': 'sk-AbCdEfGhIjKlMnOpQrStUvWxYz012345',
        'gitlab': 'glpat-AbCdEfGhIjKlMnOpQrSt',
        'sendgrid': 'SG.AbCdEfGhIjKlMnOp.QrStUvWxYz012345',
        'npm': 'npm_AbCdEfGhIjKlMnOpQrStUvWxYz0123456789',
        'shopify': 'shpat_0123456789abcdef0123456789abcdef',
        'stripe publishable': 'pk_live_AbCdEfGhIjKlMnOpQrSt',
        'stripe restricted': 'rk_live_AbCdEfGhIjKlMnOpQrSt',
      };
      samples.forEach((label, token) {
        final out = redactor.redactText('value $token end');
        expect(out, isNot(contains(token)), reason: label);
        expect(out, contains('********'), reason: label);
      });
    });

    test('ordinary log lines are left alone', () {
      for (final line in <String>[
        '2026-12-27T20:03:00.114Z INFO [api] GET /v1/orders 200 in 128ms',
        'order ORD-9931 total 1250.75 EGP',
        'commit 3f2a9c1b7d4e6f8a0b2c4d6e8f0a1b3c5d7e9f01',
        'version 0.3.0 built for android arm64',
        'screen 1080x2400 density 3.0',
        'id 550e8400-e29b-41d4-a716-446655440000',
        'from 2026-12-01 to 2026-12-27',
      ]) {
        expect(redactor.redactText(line), line, reason: line);
        expect(redactor.containsSensitive(line), isFalse, reason: line);
      }
    });
  });

  group('scan names what it found', () {
    test('labels a card and an email on one line', () {
      final matches =
          redactor.scan('pay 4111111111111111 for mohamed@example.test');
      expect(matches.map((match) => match.label),
          containsAll(<String>['card number', 'email']));
      expect(matches.every((match) => match.end > match.start), isTrue);
    });

    test('a clean line has no matches', () {
      expect(redactor.scan('GET /v1/orders 200'), isEmpty);
      expect(redactor.containsSensitive('GET /v1/orders 200'), isFalse);
    });

    test('a number that fails Luhn is not a card number', () {
      expect(redactor.containsSensitive('4111111111111112'), isFalse);
    });

    test('scan does not repeat the value it found', () {
      final matches = redactor.scan('token 4111111111111111');
      expect(matches.single.toString(), 'card number [6, 22)');
    });
  });
}
