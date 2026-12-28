import 'package:flutter/material.dart';

import 'bloc/pin_bloc.dart';

void main() => runApp(const BankingApp());

class BankingApp extends StatelessWidget {
  const BankingApp({super.key});

  @override
  Widget build(BuildContext context) => MaterialApp(
        home: Scaffold(
          body: BlocProvider(
            create: (_) => PinBloc(),
            child: const PinPad(),
          ),
        ),
      );
}

class PinPad extends StatelessWidget {
  const PinPad({super.key});

  @override
  Widget build(BuildContext context) {
    final state = context.watch<PinState>();
    return TextField(
      obscureText: true,
      onChanged: (value) => context.read<PinBloc>().add(PinChanged(value)),
      decoration: InputDecoration(
          labelText: state.validPin ? 'Ready' : 'Enter your PIN'),
    );
  }
}
