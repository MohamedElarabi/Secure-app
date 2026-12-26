import 'package:flutter/material.dart';

import 'api.dart';
import 'storage.dart';

void main() {
  runApp(const VulnerableApp());
}

class VulnerableApp extends StatelessWidget {
  const VulnerableApp({super.key});

  @override
  Widget build(BuildContext context) {
    return MaterialApp(
      title: 'Vulnerable App',
      home: Scaffold(
        appBar: AppBar(title: const Text('Vulnerable App')),
        body: Center(
          child: ElevatedButton(
            onPressed: () async {
              await SessionStore().saveToken('demo-token-value');
              await ApiClient().loadOrders();
            },
            child: const Text('Sign in'),
          ),
        ),
      ),
    );
  }
}
