import 'package:flutter/material.dart';
import 'package:http/http.dart' as http;

const String apiBaseUrl = 'https://api.unprotected-app.test/v1';

/// A small payment flow with no hardening at all: no pinning, no root or
/// debugger detection, no integrity check, no screen or clipboard protection.
Future<void> main() async {
  runApp(const UnprotectedApp());
}

class UnprotectedApp extends StatelessWidget {
  const UnprotectedApp({super.key});

  @override
  Widget build(BuildContext context) {
    return const MaterialApp(
        home: Scaffold(body: Center(child: Text('Unprotected App'))));
  }
}

class CheckoutClient {
  Future<String> signIn(String user, String password) async {
    final response = await http.post(
      Uri.parse('$apiBaseUrl/auth/login'),
      body: <String, String>{'user': user, 'password': password},
    );
    return response.body;
  }

  Future<String> transfer(String reference) async {
    final response = await http.post(
      Uri.parse('$apiBaseUrl/payments/transfer'),
      body: <String, String>{'note': reference},
    );
    return response.body;
  }
}
