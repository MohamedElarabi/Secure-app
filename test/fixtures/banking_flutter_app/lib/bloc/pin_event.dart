part of 'pin_bloc.dart';

abstract class PinEvent {
  const PinEvent();
}

class PinChanged extends PinEvent {
  const PinChanged(this.pin);

  final String pin;
}

class PinSubmitted extends PinEvent {
  const PinSubmitted(this.pin, {required this.attempt});

  final String pin;
  final int attempt;
}

class PinReset extends PinEvent {
  const PinReset();
}
