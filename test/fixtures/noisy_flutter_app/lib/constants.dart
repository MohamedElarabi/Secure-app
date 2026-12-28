/// Resource and route constants. None of these are credentials, and a scan
/// that reports them is noise the team has to triage by hand.
class Assets {
  static const String IC_SAVING_PASSWORD =
      'assets/icons/ic_saving_password.png';
  static const String IC_VERIFY_TOKEN = 'assets/icons/ic_verify_token.svg';
  static const String IC_RESET_PIN_TOKEN =
      'assets/icons/ic_reset_pin_token.png';
  static const String NI_SDK_PIN_TOKEN = 'assets/icons/ni_sdk_pin_token.png';
  static const String BIOMETRIC_BIO_TOKEN =
      'assets/icons/biometric_bio_token.png';
  static const String CARD_PAN_ICON = 'assets/icons/card_pan.png';
  static const String PASSWORD_STRENGTH = 'assets/icons/password_strength.png';
}

class Routes {
  static const String VERIFY_TOKEN = '/v1/verify';
  static const String RESET_PIN_TOKEN = '/v1/reset-pin';
  static const String SESSION = '/v1/session';
  static const String ACCOUNT = 'https://api.fintech.test/v1/account';
}
