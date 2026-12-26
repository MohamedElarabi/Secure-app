import 'package:shared_preferences/shared_preferences.dart';

/// Stores the session token where anyone with device access can read it.
class SessionStore {
  static const String _authTokenKey = 'auth_token';

  Future<void> saveToken(String token) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString(_authTokenKey, token);
  }

  Future<String?> readToken() async {
    final prefs = await SharedPreferences.getInstance();
    return prefs.getString(_authTokenKey);
  }
}
