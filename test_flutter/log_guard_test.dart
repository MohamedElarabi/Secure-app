// The log guard imports Flutter (for debugPrint and kReleaseMode), so it runs
// under `flutter test`, not `dart test`.

import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:secure_app/src/guard/log_guard.dart';

/// Collects everything written through `print` while [body] runs.
List<String> capturePrints(void Function() body) {
  final lines = <String>[];
  runZoned(
    body,
    zoneSpecification: ZoneSpecification(
      print: (self, parent, zone, line) => lines.add(line),
    ),
  );
  return lines;
}

Future<List<String>> capturePrintsAsync(Future<void> Function() body) async {
  final lines = <String>[];
  await runZoned(
    body,
    zoneSpecification: ZoneSpecification(
      print: (self, parent, zone, line) => lines.add(line),
    ),
  );
  return lines;
}

void main() {
  group('print', () {
    test('a line printed inside the guard zone is redacted', () {
      final guard = LogGuard();
      final lines = capturePrints(
          () => guard.run(() => print('card 4111111111111111 declined')));

      expect(lines.single, 'card ******** declined');
      expect(guard.leaks.single.source, 'print');
      expect(guard.leaks.single.labels, contains('card number'));
    });

    test('a clean line is written unchanged and is not a leak', () {
      final guard = LogGuard();
      final lines = capturePrints(
          () => guard.run(() => print('GET /v1/orders 200 in 128ms')));

      expect(lines.single, 'GET /v1/orders 200 in 128ms');
      expect(guard.leaks, isEmpty);
    });

    test('a print outside the zone is not covered, and the README says so', () {
      final guard = LogGuard();
      final lines = capturePrints(() => print('card 4111111111111111'));

      expect(lines.single, contains('4111'));
      expect(guard.leaks, isEmpty);
    });

    test('runAsync covers a print made after an await', () async {
      final guard = LogGuard();
      final lines = await capturePrintsAsync(
        () => guard.runAsync(() async {
          await Future<void>.delayed(Duration.zero);
          print('mail mohamed@example.test');
        }),
      );

      expect(lines.single, isNot(contains('mohamed@')));
      expect(guard.leaks, hasLength(1));
    });

    test('capturePrint: false leaves print alone', () {
      final guard = LogGuard(capturePrint: false);
      final lines =
          capturePrints(() => guard.run(() => print('card 4111111111111111')));

      expect(lines.single, contains('4111'));
    });
  });

  group('strict mode', () {
    test('a leaked secret throws instead of being written', () {
      final guard = LogGuard(strict: true);
      final lines = <String>[];

      expect(
        () => runZoned(
          () => guard.run(() => print('card 4111111111111111')),
          zoneSpecification: ZoneSpecification(
              print: (self, parent, zone, line) => lines.add(line)),
        ),
        throwsA(isA<StrictRedactionException>()),
      );
      expect(lines, isEmpty);
      expect(guard.leaks, hasLength(1));
    });

    test('a release build never throws, it redacts and records', () {
      final guard = LogGuard(strict: true, isRelease: () => true);
      final lines =
          capturePrints(() => guard.run(() => print('card 4111111111111111')));

      expect(lines.single, 'card ********');
      expect(guard.leaks, hasLength(1));
    });

    test('a clean line never throws, even in strict mode', () {
      final guard = LogGuard(strict: true);
      final lines = capturePrints(
          () => guard.run(() => print('order ORD-9931 total 1250.75')));

      expect(lines.single, 'order ORD-9931 total 1250.75');
    });

    test('assertNoLeaks fails a test that leaked and stays quiet when clean',
        () {
      final guard = LogGuard();
      guard.assertNoLeaks();

      capturePrints(() => guard.run(() => print('card 4111111111111111')));
      expect(guard.assertNoLeaks, throwsA(isA<StrictRedactionException>()));

      guard.clearLeaks();
      expect(guard.assertNoLeaks, returnsNormally);
    });

    test('the exception names the rule and never repeats the value', () {
      final guard = LogGuard(strict: true);
      try {
        runZoned(() => guard.run(() => print('card 4111111111111111')));
        fail('strict mode should have thrown');
      } on StrictRedactionException catch (error) {
        expect(error.leak.summary, contains('card number'));
        expect(error.leak.summary, isNot(contains('4111')));
        expect(error.toString(), isNot(contains('4111')));
        expect(error.leak.redacted, contains('********'));
      }
    });
  });

  group('debugPrint', () {
    test('is redacted through the installed override', () {
      final real = debugPrint;
      final written = <String>[];
      debugPrint =
          (String? message, {int? wrapWidth}) => written.add(message ?? '');
      final guard = LogGuard()..installDebugPrint();
      try {
        debugPrint(
            'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl');

        expect(written.single, isNot(contains('eyJhbGci')));
        expect(written.single, contains('Authorization: Bearer ********'));
        expect(guard.leaks.single.source, 'debugPrint');
      } finally {
        LogGuard.restoreDebugPrint();
        debugPrint = real;
      }
    });

    test('is silent in a release build', () {
      final real = debugPrint;
      final written = <String>[];
      debugPrint =
          (String? message, {int? wrapWidth}) => written.add(message ?? '');
      LogGuard(silenceDebugPrintInRelease: true, isRelease: () => true)
          .installDebugPrint();
      try {
        debugPrint('anything at all, secret or not');
        expect(written, isEmpty);
      } finally {
        LogGuard.restoreDebugPrint();
        debugPrint = real;
      }
    });

    test('still writes in a debug build when silencing is on', () {
      final real = debugPrint;
      final written = <String>[];
      debugPrint =
          (String? message, {int? wrapWidth}) => written.add(message ?? '');
      LogGuard(silenceDebugPrintInRelease: true, isRelease: () => false)
          .installDebugPrint();
      try {
        debugPrint('plain line');
        expect(written.single, 'plain line');
      } finally {
        LogGuard.restoreDebugPrint();
        debugPrint = real;
      }
    });

    test('restoreDebugPrint puts the original back', () {
      final real = debugPrint;
      void original(String? message, {int? wrapWidth}) {}
      debugPrint = original;
      try {
        LogGuard().installDebugPrint();
        expect(identical(debugPrint, original), isFalse);
        expect(LogGuard.debugPrintInstalled, isTrue);

        LogGuard.restoreDebugPrint();
        expect(identical(debugPrint, original), isTrue);
        expect(LogGuard.debugPrintInstalled, isFalse);
      } finally {
        debugPrint = real;
      }
    });
  });

  group('handle', () {
    test('covers a channel of your own, such as a file sink', () {
      final guard = LogGuard();
      final out = guard.handle('file', 'write card 4111111111111111');

      expect(out, 'write card ********');
      expect(guard.leaks.single.source, 'file');
    });

    test('returns a clean line untouched', () {
      final guard = LogGuard();
      expect(guard.handle('file', 'write report.json'), 'write report.json');
      expect(guard.leaks, isEmpty);
    });
  });
}
