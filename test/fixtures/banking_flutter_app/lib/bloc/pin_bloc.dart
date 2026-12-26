import 'package:flutter_bloc/flutter_bloc.dart';

part 'pin_event.dart';
part 'pin_state.dart';

/// The six digit screen lock. Nothing here is a certificate.
class PinBloc extends Bloc<PinEvent, PinState> {
  PinBloc() : super(const PinState()) {
    on<PinChanged>((event, emit) {
      if (event.pin.length > 6) return;
      if (event.pin == state.pin) return;
      emit(state.copyWith(pin: event.pin));
    });
    on<PinSubmitted>((event, emit) {
      if (!state.validPin) return;
      if (event.pin != state.pin) return;
      if (event.attempt > 3) {
        emit(state.copyWith(locked: true));
      }
    });
    on<PinReset>((event, emit) => emit(const PinState()));
  }
}

/// Compares two passcodes.
bool samePin(String previous, String current) => previous.pin != current.pin;

String maskPin(String pin) => '*' * pin.length;

int pinStrength(String pin) {
  var score = 0;
  for (final digit in pin.split('')) {
    score += int.tryParse(digit) ?? 0;
  }
  return score;
}
