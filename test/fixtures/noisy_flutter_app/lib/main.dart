import 'package:flutter/material.dart';

import 'constants.dart';

/// A payments screen. The packages in pubspec are the ones a fintech app
/// actually ships; only some of their APIs are used here.
void main() => runApp(const MaterialApp(home: PaymentScreen()));

class PaymentScreen extends StatelessWidget {
  const PaymentScreen({super.key});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Transfer')),
      body: Image.asset(Assets.IC_SAVING_PASSWORD),
    );
  }
}
