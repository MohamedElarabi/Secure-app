/// Build configuration for the demo app.
class AppConfig {
  static const String apiBaseUrl = 'http://api.vulnerable-app.test/v1';

  // Secrets that should never live in source control.
  static const String awsAccessKeyId = 'AKIAZ7Q2XK4M9PLR3TUV';
  static const String googleApiKey = 'AIzaSyB9xQ2mK7pLr4TvW8nZc3FdGh1Jk6MnO0S';
  static const String stripeSecret = 'sk_live_51H8xQ2mK7pLr4TvW8nZc3Fd';
  static const String githubToken = 'ghp_R4nd0mT0k3nV4lu3F0rF1xtur3T3st1ngR4n';
  static const String analyticsToken =
      'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6Ik1vaGFtZWQifQ.4mZ8kQ2pLr7TvW1nBc5FgH8jK3NsXe6Yd9Aa24mZ8kQ';
  static const String signingSeed =
      'q8Zr2LmX7pQ4vT9wY3nB6kJ1hG5sD0fA8cE2uR7iO3bN';
  static const String dbPassword = 'Sup3rS3cretPassw0rdForDemo';
  static const String legacyPushKey =
      'AAAAz9Xq2Lm:APA91bH4mZ8kQ2pLr7TvW1nBc5FgH8jK3NsXe6Yd9Aa2Bb4Cc6Dd8Ee0Ff2Gg4Hh6Ii8Jj0Kk2Ll4Mm6Nn8Oo0Pp2Qq4Rr6Ss8Tt0Uu2Vv4Ww6Xx8Yy0Zz2';
  static const String slackToken =
      'xoxb-2451678302914-3184729051623-Kd8Qm2Lp7TvW1nBc5FgH8jK3';

  static const String privateKeyPem = '''
-----BEGIN RSA PRIVATE KEY-----
MIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB
aFDrBz0pQ0kQ0m8bq1n4z5x7v9t2w4y6u8i0o2p4l6k8j0h2g4f6d8s0a2
-----END RSA PRIVATE KEY-----
''';
}
