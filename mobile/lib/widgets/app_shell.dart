// ============================================
// AppShell — Bottom Navigation wrapper
// WHY: This widget wraps all tabbed screens with a consistent
// bottom NavigationBar. StatefulNavigationShell from GoRouter
// preserves each tab's state independently (scroll position, etc.).
// ============================================

import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';

class AppShell extends StatelessWidget {
  /// The navigation shell provided by GoRouter's StatefulShellRoute.
  /// It manages which branch (tab) is currently active.
  final StatefulNavigationShell navigationShell;

  const AppShell({super.key, required this.navigationShell});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      // The body shows whichever tab/branch is currently selected
      body: navigationShell,

      // ── Bottom Navigation Bar ──
      bottomNavigationBar: NavigationBar(
        // Current tab index comes from GoRouter's shell
        selectedIndex: navigationShell.currentIndex,

        // When user taps a tab, tell GoRouter to switch branches
        onDestinationSelected: (int index) {
          // WHY goBranch with initialLocation: If user taps the
          // already-selected tab, it pops back to the root of that tab
          // (like Instagram/Twitter behavior).
          navigationShell.goBranch(
            index,
            initialLocation: index == navigationShell.currentIndex,
          );
        },

        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.dashboard_outlined),
            selectedIcon: Icon(Icons.dashboard),
            label: 'Dashboard',
          ),
          NavigationDestination(
            icon: Icon(Icons.lock_outline),
            selectedIcon: Icon(Icons.lock),
            label: 'Vault',
          ),
          NavigationDestination(
            icon: Icon(Icons.security_outlined),
            selectedIcon: Icon(Icons.security),
            label: 'Tools',
          ),
          NavigationDestination(
            icon: Icon(Icons.settings_outlined),
            selectedIcon: Icon(Icons.settings),
            label: 'Settings',
          ),
        ],
      ),
    );
  }
}
