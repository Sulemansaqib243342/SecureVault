class ApiEndpoints {
  ApiEndpoints._();

  // 10.0.2.2 is Android Emulator's loopback alias for localhost of the host machine
  static const String defaultBaseUrl = 'http://10.0.2.2:5050/api/v1';

  static const String health = '/health';
  static const String register = '/auth/register';
  static const String login = '/auth/login';
  static const String googleAuth = '/auth/google';
  static const String refresh = '/auth/refresh';
  static const String logout = '/auth/logout';
  static const String sync = '/vault/sync';
  static const String threatReport = '/threats/report';
}
