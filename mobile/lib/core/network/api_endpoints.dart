class ApiEndpoints {
  ApiEndpoints._();

  static const String _envBaseUrl = String.fromEnvironment('API_BASE_URL');

  // Configurable at build time via --dart-define=API_BASE_URL=https://your-api.onrender.com/api/v1
  // Falls back to Android Emulator loopback (10.0.2.2) in debug builds.
  static const String defaultBaseUrl =
      _envBaseUrl != '' ? _envBaseUrl : 'http://10.0.2.2:5050/api/v1';

  static const String health = '/health';
  static const String register = '/auth/register';
  static const String login = '/auth/login';
  static const String googleAuth = '/auth/google';
  static const String refresh = '/auth/refresh';
  static const String logout = '/auth/logout';
  static const String sync = '/vault/sync';
  static const String threatReport = '/threats/report';
  static const String trustedApps = '/trusted-apps';
  static const String analyze = '/analyze';
  static const String wifiCanary = '/wifi/canary';
}
