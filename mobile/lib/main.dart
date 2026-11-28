// ============================================
// main.dart — SecureVault Entry Point
// Updated with WidgetsBindingObserver for background auto-lock
// ============================================

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:go_router/go_router.dart';
import 'package:provider/provider.dart';

import 'core/constants/app_theme.dart';
import 'core/providers/app_provider.dart';
import 'core/router/app_router.dart';
import 'features/auth/providers/auth_provider.dart';
import 'features/breach/providers/breach_provider.dart';
import 'features/dashboard/providers/dashboard_provider.dart';
import 'features/permissions/providers/permission_provider.dart';
import 'features/phishing/providers/phishing_provider.dart';
import 'features/vault/providers/vault_provider.dart';
import 'features/wifi/providers/wifi_provider.dart';

void main() async {
  WidgetsFlutterBinding.ensureInitialized();

  await SystemChrome.setPreferredOrientations([
    DeviceOrientation.portraitUp,
  ]);

  SystemChrome.setSystemUIOverlayStyle(const SystemUiOverlayStyle(
    statusBarColor: Colors.transparent,
    statusBarIconBrightness: Brightness.light,
    systemNavigationBarColor: Color(0xFF1A1F38),
    systemNavigationBarIconBrightness: Brightness.light,
  ));

  runApp(const SecureVaultApp());
}

class SecureVaultApp extends StatefulWidget {
  const SecureVaultApp({super.key});

  @override
  State<SecureVaultApp> createState() => _SecureVaultAppState();
}

class _SecureVaultAppState extends State<SecureVaultApp> with WidgetsBindingObserver {
  late final AppProvider _appProvider;
  late final VaultProvider _vaultProvider;
  late final AuthProvider _authProvider;
  late final BreachProvider _breachProvider;
  late final PermissionProvider _permissionProvider;
  late final PhishingProvider _phishingProvider;
  late final WifiProvider _wifiProvider;
  late final DashboardProvider _dashboardProvider;
  late final GoRouter _router;

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
    _appProvider = AppProvider()..initialize();
    _vaultProvider = VaultProvider()..initialize();
    _authProvider = AuthProvider()..initialize();
    _breachProvider = BreachProvider();
    _permissionProvider = PermissionProvider();
    _phishingProvider = PhishingProvider();
    _wifiProvider = WifiProvider();
    _dashboardProvider = DashboardProvider();
    _router = AppRouter.createRouter(_appProvider);
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    // WHY: Automatically lock the vault when backgrounded to prevent
    // unauthorized access from recent-apps switcher or physical theft.
    if (state == AppLifecycleState.paused || state == AppLifecycleState.hidden) {
      _vaultProvider.onAppPaused();
    } else if (state == AppLifecycleState.resumed) {
      _vaultProvider.onAppResumed();
    }
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    _router.dispose();
    _dashboardProvider.dispose();
    _wifiProvider.dispose();
    _phishingProvider.dispose();
    _permissionProvider.dispose();
    _breachProvider.dispose();
    _authProvider.dispose();
    _vaultProvider.dispose();
    _appProvider.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    return MultiProvider(
      providers: [
        ChangeNotifierProvider.value(value: _appProvider),
        ChangeNotifierProvider.value(value: _vaultProvider),
        ChangeNotifierProvider.value(value: _authProvider),
        ChangeNotifierProvider.value(value: _breachProvider),
        ChangeNotifierProvider.value(value: _permissionProvider),
        ChangeNotifierProvider.value(value: _phishingProvider),
        ChangeNotifierProvider.value(value: _wifiProvider),
        ChangeNotifierProvider.value(value: _dashboardProvider),
      ],
      child: MaterialApp.router(
        title: 'SecureVault',
        debugShowCheckedModeBanner: false,
        theme: AppTheme.darkTheme,
        routerConfig: _router,
      ),
    );
  }
}
