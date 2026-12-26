import 'dart:io';

import 'package:secure_app/src/cli/runner.dart';

Future<void> main(List<String> arguments) async {
  final code = await SecureAppCli().run(arguments);
  await stdout.flush();
  exit(code);
}
