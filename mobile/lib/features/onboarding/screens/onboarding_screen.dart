// ============================================
// OnboardingScreen — First-launch introduction slides
// WHY: Onboarding educates the user about SecureVault's key features
// before they start using the app. It only shows once — after
// completion, AppProvider saves a flag to flutter_secure_storage.
// ============================================

import 'package:flutter/material.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../../core/providers/app_provider.dart';

/// Data model for each onboarding page
class _OnboardingPageData {
  final IconData icon;
  final String title;
  final String description;
  final Color iconColor;

  const _OnboardingPageData({
    required this.icon,
    required this.title,
    required this.description,
    required this.iconColor,
  });
}

class OnboardingScreen extends StatefulWidget {
  const OnboardingScreen({super.key});

  @override
  State<OnboardingScreen> createState() => _OnboardingScreenState();
}

class _OnboardingScreenState extends State<OnboardingScreen> {
  final PageController _pageController = PageController();
  int _currentPage = 0;

  // Three onboarding slides showcasing SecureVault's key features
  final List<_OnboardingPageData> _pages = const [
    _OnboardingPageData(
      icon: Icons.lock_outline,
      title: 'Secure Your Passwords',
      description:
          'Store passwords, cards, and notes with military-grade '
          'AES-256 encryption. Your master password never leaves '
          'your device — zero-knowledge architecture.',
      iconColor: AppColors.primary,
    ),
    _OnboardingPageData(
      icon: Icons.shield_outlined,
      title: 'Detect Cyber Threats',
      description:
          'Scan for phishing links, audit app permissions, check '
          'Wi-Fi network security, and find leaked passwords — '
          'all in one app.',
      iconColor: AppColors.secondary,
    ),
    _OnboardingPageData(
      icon: Icons.verified_user_outlined,
      title: 'Your Privacy, Our Priority',
      description:
          'Your data is encrypted on your phone before syncing. '
          'Even our servers cannot read your information. '
          'Built for students, by a student.',
      iconColor: AppColors.safe,
    ),
  ];

  @override
  void dispose() {
    _pageController.dispose();
    super.dispose();
  }

  /// Called when user finishes onboarding
  void _completeOnboarding() {
    // Save completion flag — GoRouter redirect will navigate to home
    context.read<AppProvider>().completeOnboarding();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: AppColors.background,
      body: SafeArea(
        child: Column(
          children: [
            // ── Skip Button (top-right) ──
            Align(
              alignment: Alignment.centerRight,
              child: TextButton(
                onPressed: _completeOnboarding,
                child: Text(
                  _currentPage == _pages.length - 1 ? '' : 'Skip',
                  style: const TextStyle(color: AppColors.textHint, fontSize: 16),
                ),
              ),
            ),

            // ── Page Slides ──
            Expanded(
              child: PageView.builder(
                controller: _pageController,
                itemCount: _pages.length,
                onPageChanged: (index) {
                  setState(() => _currentPage = index);
                },
                itemBuilder: (context, index) {
                  final page = _pages[index];
                  return _buildPage(page);
                },
              ),
            ),

            // ── Dot Indicators ──
            Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: List.generate(
                _pages.length,
                (index) => AnimatedContainer(
                  duration: const Duration(milliseconds: 300),
                  margin: const EdgeInsets.symmetric(horizontal: 4),
                  width: _currentPage == index ? 28 : 8,
                  height: 8,
                  decoration: BoxDecoration(
                    color: _currentPage == index
                        ? AppColors.primary
                        : AppColors.cardBorder,
                    borderRadius: BorderRadius.circular(4),
                  ),
                ),
              ),
            ),

            const SizedBox(height: 32),

            // ── Next / Get Started Button ──
            Padding(
              padding: const EdgeInsets.symmetric(horizontal: 32),
              child: SizedBox(
                width: double.infinity,
                child: ElevatedButton(
                  onPressed: () {
                    if (_currentPage == _pages.length - 1) {
                      // Last page — finish onboarding
                      _completeOnboarding();
                    } else {
                      // Go to next page with smooth animation
                      _pageController.nextPage(
                        duration: const Duration(milliseconds: 400),
                        curve: Curves.easeInOut,
                      );
                    }
                  },
                  child: Text(
                    _currentPage == _pages.length - 1 ? 'Get Started' : 'Next',
                  ),
                ),
              ),
            ),

            const SizedBox(height: 40),
          ],
        ),
      ),
    );
  }

  /// Builds a single onboarding page with icon, title, and description
  Widget _buildPage(_OnboardingPageData page) {
    return Padding(
      padding: const EdgeInsets.symmetric(horizontal: 32),
      child: Column(
        mainAxisAlignment: MainAxisAlignment.center,
        children: [
          // Glowing icon container
          Container(
            width: 140,
            height: 140,
            decoration: BoxDecoration(
              shape: BoxShape.circle,
              color: page.iconColor.withValues(alpha: 0.1),
              border: Border.all(
                color: page.iconColor.withValues(alpha: 0.3),
                width: 2,
              ),
            ),
            child: Icon(page.icon, size: 64, color: page.iconColor),
          ),
          const SizedBox(height: 48),

          // Title
          Text(
            page.title,
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 28,
              fontWeight: FontWeight.bold,
              color: AppColors.textPrimary,
            ),
          ),
          const SizedBox(height: 16),

          // Description
          Text(
            page.description,
            textAlign: TextAlign.center,
            style: const TextStyle(
              fontSize: 16,
              color: AppColors.textSecondary,
              height: 1.5,
            ),
          ),
        ],
      ),
    );
  }
}
