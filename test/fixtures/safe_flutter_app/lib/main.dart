import 'package:flutter/material.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;

const String apiBaseUrl = 'https://api.safe-app.test/v1';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  const storage = FlutterSecureStorage();
  await storage.write(key: 'session', value: await _signIn());
  runApp(const SafeApp());
}

Future<String> _signIn() async {
  final response = await http.post(
    Uri.parse('$apiBaseUrl/auth/login'),
    body: <String, String>{'email': 'user@example.test'},
  );
  return response.body;
}

class SafeApp extends StatelessWidget {
  const SafeApp({super.key});

  @override
  Widget build(BuildContext context) {
    return const MaterialApp(
        home: Scaffold(body: Center(child: Text('Safe App'))));
  }
}
