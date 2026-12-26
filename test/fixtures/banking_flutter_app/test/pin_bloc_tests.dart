// Named _tests.dart, not _test.dart, so the scanner's own test runner does not
// pick it up: this file exists to look like a real app's test suite.
import 'package:banking_flutter_app/bloc/pin_bloc.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('a six digit pin is valid', () {
    const state = PinState(pin: '123456');
    expect(state.validPin, isTrue);
    expect(state.canSubmit, isTrue);
  });

  test('a short pin is not valid', () {
    const state = PinState(pin: '1234');
    expect(state.validPin, isFalse);
  });

  test('PinChanged carries the passcode', () {
    const event = PinChanged('123456');
    expect(event.pin, '123456');
  });

  test('samePin compares two passcodes', () {
    expect(samePin('123456', '123456'), isFalse);
  });
}
