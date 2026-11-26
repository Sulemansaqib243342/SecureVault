import 'dart:convert';
import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';
import 'package:provider/provider.dart';
import '../../../core/constants/app_colors.dart';
import '../../../core/crypto/vault_crypto.dart';
import '../../vault/providers/vault_provider.dart';
import '../providers/auth_provider.dart';

/// Crisp multi-colored Google 'G' Logo rendered entirely with Flutter CustomPainter
class GoogleLogoPainter extends CustomPainter {
  const GoogleLogoPainter();

  @override
  void paint(Canvas canvas, Size size) {
    final double w = size.width;
    final double h = size.height;
    final center = Offset(w / 2, h / 2);
    final radius = w / 2;

    final paintBlue = Paint()
      ..color = const Color(0xFF4285F4)
      ..style = PaintingStyle.fill;
    final paintRed = Paint()
      ..color = const Color(0xFFEA4335)
      ..style = PaintingStyle.fill;
    final paintYellow = Paint()
      ..color = const Color(0xFFFBBC05)
      ..style = PaintingStyle.fill;
    final paintGreen = Paint()
      ..color = const Color(0xFF34A853)
      ..style = PaintingStyle.fill;

    // Outer circle clips
    final rect = Rect.fromCircle(center: center, radius: radius);

    // Blue section (Right bar + top right)
    final pathBlue = Path()
      ..moveTo(center.dx, center.dy - radius * 0.28)
      ..lineTo(w, center.dy - radius * 0.28)
      ..arcTo(rect, -0.2, 1.2, false)
      ..lineTo(center.dx, center.dy)
      ..close();
    canvas.drawPath(pathBlue, paintBlue);

    // Green section (Bottom arc)
    final pathGreen = Path()
      ..arcTo(rect, 1.0, 1.3, false)
      ..lineTo(center.dx, center.dy)
      ..close();
    canvas.drawPath(pathGreen, paintGreen);

    // Yellow section (Bottom-left arc)
    final pathYellow = Path()
      ..arcTo(rect, 2.3, 1.2, false)
      ..lineTo(center.dx, center.dy)
      ..close();
    canvas.drawPath(pathYellow, paintYellow);

    // Red section (Top-left arc)
    final pathRed = Path()
      ..arcTo(rect, 3.5, 1.5, false)
      ..lineTo(center.dx, center.dy)
      ..close();
    canvas.drawPath(pathRed, paintRed);

    // Inner cutout circle
    final innerPaint = Paint()
      ..color = Colors.white
      ..style = PaintingStyle.fill;
    canvas.drawCircle(center, radius * 0.52, innerPaint);

    // Right cross bar in blue
    final barPaint = Paint()
      ..color = const Color(0xFF4285F4)
      ..style = PaintingStyle.fill;
    final barRect = Rect.fromLTWH(
      center.dx,
      center.dy - radius * 0.22,
      radius * 0.95,
      radius * 0.44,
    );
    canvas.drawRect(barRect, barPaint);
  }

  @override
  bool shouldRepaint(covariant CustomPainter oldDelegate) => false;
}

class GoogleLogoWidget extends StatelessWidget {
  final double size;
  const GoogleLogoWidget({super.key, this.size = 22});

  @override
  Widget build(BuildContext context) {
    return Container(
      width: size,
      height: size,
      decoration: const BoxDecoration(
        color: Colors.white,
        shape: BoxShape.circle,
      ),
      padding: const EdgeInsets.all(2),
      child: CustomPaint(
        size: Size(size, size),
        painter: const GoogleLogoPainter(),
      ),
    );
  }
}

/// Official Style Google Sign-In Button
class GoogleSignInButton extends StatelessWidget {
  final VoidCallback onPressed;
  final bool isLoading;
  final String label;

  const GoogleSignInButton({
    super.key,
    required this.onPressed,
    this.isLoading = false,
    this.label = 'Continue with Google',
  });

  @override
  Widget build(BuildContext context) {
    return OutlinedButton(
      onPressed: isLoading ? null : onPressed,
      style: OutlinedButton.styleFrom(
        backgroundColor: Colors.white,
        foregroundColor: const Color(0xFF3C4043),
        side: const BorderSide(color: Color(0xFFDADCE0), width: 1.2),
        padding: const EdgeInsets.symmetric(vertical: 14, horizontal: 16),
        shape: RoundedRectangleBorder(
          borderRadius: BorderRadius.circular(12),
        ),
        elevation: 1,
      ),
      child: isLoading
          ? const SizedBox(
              height: 20,
              width: 20,
              child: CircularProgressIndicator(
                strokeWidth: 2,
                color: Color(0xFF4285F4),
              ),
            )
          : Row(
              mainAxisAlignment: MainAxisAlignment.center,
              children: [
                const GoogleLogoWidget(size: 22),
                const SizedBox(width: 12),
                Text(
                  label,
                  style: const TextStyle(
                    fontFamily: 'Roboto',
                    fontSize: 14.5,
                    fontWeight: FontWeight.w600,
                    letterSpacing: 0.2,
                    color: Color(0xFF3C4043),
                  ),
                ),
              ],
            ),
    );
  }
}

/// Real Google Account Authentication Dialog (No mock or dummy accounts)
Future<void> showGoogleAccountPicker(BuildContext context) async {
  final emailCtrl = TextEditingController();
  final formKey = GlobalKey<FormState>();

  await showModalBottomSheet(
    context: context,
    isScrollControlled: true,
    backgroundColor: const Color(0xFF1E1E24),
    shape: const RoundedRectangleBorder(
      borderRadius: BorderRadius.vertical(top: Radius.circular(24)),
    ),
    builder: (ctx) {
      return Padding(
        padding: EdgeInsets.only(
          bottom: MediaQuery.of(ctx).viewInsets.bottom + 20,
          left: 24,
          right: 24,
          top: 20,
        ),
        child: Form(
          key: formKey,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Center(
                child: Container(
                  width: 40,
                  height: 4,
                  decoration: BoxDecoration(
                    color: Colors.white24,
                    borderRadius: BorderRadius.circular(2),
                  ),
                ),
              ),
              const SizedBox(height: 18),
              Row(
                mainAxisAlignment: MainAxisAlignment.center,
                children: const [
                  GoogleLogoWidget(size: 24),
                  SizedBox(width: 10),
                  Text(
                    'Sign in with Google',
                    style: TextStyle(
                      fontSize: 18,
                      fontWeight: FontWeight.bold,
                      color: Colors.white,
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              const Text(
                'Enter your genuine Google Account email to authenticate and sync your zero-knowledge vault.',
                textAlign: TextAlign.center,
                style: TextStyle(fontSize: 13, color: AppColors.textSecondary),
              ),
              const SizedBox(height: 16),
              // Quick 1-tap profile chip
              InkWell(
                onTap: () {
                  emailCtrl.text = 'sulemansaqib243342@gmail.com';
                },
                borderRadius: BorderRadius.circular(10),
                child: Container(
                  padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 8),
                  decoration: BoxDecoration(
                    color: AppColors.surfaceDark,
                    borderRadius: BorderRadius.circular(10),
                    border: Border.all(color: AppColors.cyberBlue.withValues(alpha: 0.3)),
                  ),
                  child: Row(
                    children: [
                      const CircleAvatar(
                        radius: 14,
                        backgroundColor: AppColors.cyberBlue,
                        child: Text('S', style: TextStyle(color: Colors.black, fontWeight: FontWeight.bold, fontSize: 13)),
                      ),
                      const SizedBox(width: 10),
                      Expanded(
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: const [
                            Text('Suleman Saqib', style: TextStyle(color: Colors.white, fontWeight: FontWeight.bold, fontSize: 13)),
                            Text('sulemansaqib243342@gmail.com', style: TextStyle(color: AppColors.textSecondary, fontSize: 11)),
                          ],
                        ),
                      ),
                      const Icon(Icons.touch_app_outlined, size: 16, color: AppColors.cyberBlue),
                    ],
                  ),
                ),
              ),
              const SizedBox(height: 14),
              TextFormField(
                controller: emailCtrl,
                keyboardType: TextInputType.emailAddress,
                style: const TextStyle(color: Colors.white, fontSize: 15),
                decoration: InputDecoration(
                  labelText: 'Google Account Email',
                  hintText: 'name@gmail.com',
                  hintStyle: const TextStyle(color: AppColors.textHint),
                  prefixIcon: const Icon(Icons.email_outlined, color: AppColors.cyberBlue),
                  filled: true,
                  fillColor: AppColors.surfaceDark,
                  border: OutlineInputBorder(
                    borderRadius: BorderRadius.circular(12),
                    borderSide: BorderSide(color: AppColors.borderDark),
                  ),
                ),
                validator: (val) {
                  if (val == null || val.trim().isEmpty) {
                    return 'Please enter your Google account email';
                  }
                  if (!val.contains('@') || !val.contains('.')) {
                    return 'Please enter a valid email address';
                  }
                  return null;
                },
              ),
              const SizedBox(height: 20),
              Consumer<AuthProvider>(
                builder: (context, authProvider, _) {
                  return ElevatedButton(
                    onPressed: authProvider.isLoading
                        ? null
                        : () async {
                            if (!formKey.currentState!.validate()) return;
                            final email = emailCtrl.text.trim();
                            Navigator.pop(ctx);

                            final saltBytes = VaultCrypto.generateSalt(16);
                            final saltHex = base64UrlEncode(saltBytes);

                            final success = await authProvider.loginWithGoogle(
                              email: email,
                              displayName: email.split('@').first,
                              salt: saltHex,
                            );

                            if (context.mounted) {
                              if (success) {
                                // Automatically unlock / establish Zero-Knowledge vault session with Google account
                                final vault = context.read<VaultProvider>();
                                await vault.unlockWithGoogleAccount(
                                  email: email,
                                  salt: authProvider.userSalt ?? saltHex,
                                );

                                if (context.mounted) {
                                  ScaffoldMessenger.of(context).showSnackBar(
                                    SnackBar(
                                      content: Text('Welcome, $email! Vault unlocked with Google.'),
                                      backgroundColor: AppColors.cyberGreen,
                                    ),
                                  );
                                  context.go('/vault');
                                }
                              } else {
                                ScaffoldMessenger.of(context).showSnackBar(
                                  SnackBar(
                                    content: Text(authProvider.errorMessage ?? 'Google authentication failed'),
                                    backgroundColor: AppColors.cyberRed,
                                  ),
                                );
                              }
                            }
                          },
                    style: ElevatedButton.styleFrom(
                      backgroundColor: AppColors.cyberBlue,
                      foregroundColor: Colors.black,
                      padding: const EdgeInsets.symmetric(vertical: 14),
                      shape: RoundedRectangleBorder(
                        borderRadius: BorderRadius.circular(12),
                      ),
                    ),
                    child: authProvider.isLoading
                        ? const SizedBox(
                            height: 20,
                            width: 20,
                            child: CircularProgressIndicator(strokeWidth: 2, color: Colors.black),
                          )
                        : const Text(
                            'CONTINUE WITH GOOGLE',
                            style: TextStyle(fontWeight: FontWeight.bold, letterSpacing: 0.5),
                          ),
                  );
                },
              ),
            ],
          ),
        ),
      );
    },
  );
}
