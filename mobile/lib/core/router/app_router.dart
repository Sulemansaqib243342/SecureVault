// ============================================
// AppRouter — Declarative routing with GoRouter
// WHY GoRouter: It's Flutter team's recommended router. It supports
// deep linking, StatefulShellRoute (preserves tab state), and
// redirect guards (send user to onboarding if not completed).
// ============================================

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

import '../providers/app_provider.dart';
import '../../widgets/app_shell.dart';
import '../../features/onboarding/screens/onboarding_screen.dart';
import '../../features/dashboard/screens/dashboard_screen.dart';
import '../../features/vault/screens/vault_screen.dart';
import '../../features/tools/screens/tools_screen.dart';
import '../../features/breach/screens/breach_screen.dart';
import '../../features/permissions/screens/permissions_screen.dart';
import '../../features/phishing/screens/phishing_screen.dart';
import '../../features/wifi/screens/wifi_screen.dart';
import '../../features/settings/screens/settings_screen.dart';
import '../../features/about/screens/about_screen.dart';
import '../../features/auth/screens/login_screen.dart';
import '../../features/auth/screens/register_screen.dart';

class AppRouter {
  AppRouter._();

  /// Creates the GoRouter instance. Called ONCE from main.dart.
  /// [appProvider] is passed as refreshListenable so the router
  /// re-evaluates redirects whenever app state changes.
  static GoRouter createRouter(AppProvider appProvider) {
    return GoRouter(
      initialLocation: '/dashboard',

      // WHY refreshListenable: When AppProvider calls notifyListeners()
      // (e.g., after onboarding completes), GoRouter automatically
      // re-runs the redirect logic below.
      refreshListenable: appProvider,

      // ── Global Redirect Guard ──
      redirect: (BuildContext context, GoRouterState state) {
        // While loading saved state, don't redirect anywhere
        if (appProvider.isLoading) return null;

        final isOnOnboarding = state.matchedLocation == '/onboarding';

        // User hasn't completed onboarding → force them there
        if (!appProvider.isOnboardingComplete && !isOnOnboarding) {
          return '/onboarding';
        }

        // User completed onboarding but is still on onboarding page → go home
        if (appProvider.isOnboardingComplete && isOnOnboarding) {
          return '/dashboard';
        }

        return null; // No redirect needed
      },

      routes: [
        // ── Onboarding Route (shown only on first launch) ──
        GoRoute(
          path: '/onboarding',
          builder: (context, state) => const OnboardingScreen(),
        ),

        // ── Authentication Routes (Cloud Sync) ──
        GoRoute(
          path: '/login',
          builder: (context, state) => const LoginScreen(),
        ),
        GoRoute(
          path: '/register',
          builder: (context, state) => const RegisterScreen(),
        ),

        // ── Main App Shell with Bottom Navigation ──
        // WHY StatefulShellRoute: It preserves the state of each tab.
        // If the user scrolls down in Vault, switches to Dashboard,
        // then comes back to Vault, their scroll position is preserved.
        StatefulShellRoute.indexedStack(
          builder: (context, state, navigationShell) {
            return AppShell(navigationShell: navigationShell);
          },
          branches: [
            // Tab 0: Dashboard (Security Score)
            StatefulShellBranch(
              routes: [
                GoRoute(
                  path: '/dashboard',
                  builder: (context, state) => const DashboardScreen(),
                ),
              ],
            ),

            // Tab 1: Password Vault
            StatefulShellBranch(
              routes: [
                GoRoute(
                  path: '/vault',
                  builder: (context, state) => const VaultScreen(),
                ),
              ],
            ),

            // Tab 2: Security Tools
            StatefulShellBranch(
              routes: [
                GoRoute(
                  path: '/tools',
                  builder: (context, state) => const ToolsScreen(),
                  routes: [
                    // Sub-routes under tools (push on top, not a new tab)
                    GoRoute(
                      path: 'breach',
                      builder: (context, state) => const BreachScreen(),
                    ),
                    GoRoute(
                      path: 'permissions',
                      builder: (context, state) => const PermissionsScreen(),
                    ),
                    GoRoute(
                      path: 'phishing',
                      builder: (context, state) => const PhishingScreen(),
                    ),
                    GoRoute(
                      path: 'wifi',
                      builder: (context, state) => const WifiScreen(),
                    ),
                  ],
                ),
              ],
            ),

            // Tab 3: Settings & About
            StatefulShellBranch(
              routes: [
                GoRoute(
                  path: '/settings',
                  builder: (context, state) => const SettingsScreen(),
                  routes: [
                    GoRoute(
                      path: 'about',
                      builder: (context, state) => const AboutScreen(),
                    ),
                  ],
                ),
              ],
            ),
          ],
        ),
      ],
    );
  }
}
