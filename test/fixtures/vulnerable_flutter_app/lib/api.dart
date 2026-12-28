import 'dart:convert';

import 'package:firebase_analytics/firebase_analytics.dart';
import 'package:flutter/foundation.dart';
import 'package:http/http.dart' as http;

/// Talks to the backend in a way that leaks credentials.
class ApiClient {
  static const String accessToken =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ik1vaGFtZWQifQ.4mZ8kQ2pLr7TvW1nBc5FgH8jK3NsXe6Yd9Aa24mZ8kQ';

  Future<void> loadOrders() async {
    // Token in a query string, over plain HTTP.
    final uri = Uri.parse(
      'http://api.vulnerable-app.test/v1/orders?access_token=$accessToken&user_id=42',
    );
    final response = await http.get(uri);

    // Logs the headers, including the bearer token.
    print('response headers: ${response.headers}');
    debugPrint('Authorization: Bearer $accessToken');

    const userEmail = 'mohamed@example.test';
    const nationalId = '29801011234567';
    const amount = 1250.75;

    await FirebaseAnalytics.instance.logEvent(
      name: 'checkout_started',
      parameters: {
        'email': userEmail,
        'national_id': nationalId,
        'transfer_amount': amount,
      },
    );

    // Card number straight into the URL.
    final charge = Uri.parse(
      'https://pay.vulnerable-app.test/charge?card_number=4111111111111111&cvv=737',
    );
    await http.post(charge, body: jsonEncode({'amount': amount}));
  }
}
