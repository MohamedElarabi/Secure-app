part of 'pin_bloc.dart';

class PinState {
  const PinState({
    this.pin = '',
    this.attempts = 0,
    this.locked = false,
  });

  final String pin;
  final int attempts;
  final bool locked;

  bool get validPin => pin.length == 6;

  bool get canSubmit => validPin && !locked;

  PinState copyWith({String? pin, int? attempts, bool? locked}) => PinState(
        pin: pin ?? this.pin,
        attempts: attempts ?? this.attempts,
        locked: locked ?? this.locked,
      );
}
