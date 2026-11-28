import 'package:flutter/material.dart';
import 'package:go_router/go_router.dart';
import 'package:provider/provider.dart';
import '../../../core/constants/app_colors.dart';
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

    final rect = Rect.fromCircle(center: center, radius: radius);

    final pathBlue = Path()
      ..moveTo(center.dx, center.dy - radius * 0.28)
      ..lineTo(w, center.dy - radius * 0.28)
      ..arcTo(rect, -0.2, 1.2, false)
      ..lineTo(center.dx, center.dy)
      ..close();
    canvas.drawPath(pathBlue, paintBlue);

    final pathGreen = Path()
      ..arcTo(rect, 1.0, 1.3, false)
      ..lineTo(center.dx, center.dy)
      ..close();
    canvas.drawPath(pathGreen, paintGreen);

    final pathYellow = Path()
      ..arcTo(rect, 2.3, 1.2, false)
      ..lineTo(center.dx, center.dy)
      ..close();
    canvas.drawPath(pathYellow, paintYellow);

    final pathRed = Path()
      ..arcTo(rect, 3.5, 1.5, false)
      ..lineTo(center.dx, center.dy)
      ..close();
    canvas.drawPath(pathRed, paintRed);

    final innerPaint = Paint()
      ..color = Colors.white
      ..style = PaintingStyle.fill;
    canvas.drawCircle(center, radius * 0.52, innerPaint);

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

/// Triggers native Google Sign-In and verifies the ID token on the backend.
/// WHY: Even after Google sign-in succeeds, the zero-knowledge vault still
/// requires the user's own Master Password (never derived from Google email/salt).
Future<void> showGoogleAccountPicker(BuildContext context) async {
  final authProvider = context.read<AuthProvider>();
  final success = await authProvider.loginWithGoogle();

  if (!context.mounted) return;

  if (success) {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text('Signed in as ${authProvider.userEmail}. Unlock or set your Master Password.'),
        backgroundColor: AppColors.cyberGreen,
      ),
    );
    context.go('/vault');
  } else {
    ScaffoldMessenger.of(context).showSnackBar(
      SnackBar(
        content: Text(authProvider.errorMessage ?? 'Google authentication failed'),
        backgroundColor: AppColors.cyberRed,
      ),
    );
  }
}
