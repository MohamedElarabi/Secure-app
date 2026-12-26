/// A session record that carries the passcode the user typed.
class Session {
  const Session({required this.pin, required this.otp});

  final String pin;
  final String otp;

  String get pinCode => pin;

  bool get hasPin => pin.length == 6;
}
