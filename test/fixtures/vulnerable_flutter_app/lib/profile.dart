import 'package:shared_preferences/shared_preferences.dart';

/// Caches identity data in the clear.
class ProfileCache {
  Future<void> save(String nationalId, String phone) async {
    final prefs = await SharedPreferences.getInstance();
    await prefs.setString('national_id', nationalId);
    await prefs.setString('phone_number', phone);
  }
}
