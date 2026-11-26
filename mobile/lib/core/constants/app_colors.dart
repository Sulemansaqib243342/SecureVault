// ============================================
// AppColors — SecureVault color palette
// WHY: Centralizing colors makes the whole app visually consistent
// and easy to modify. We use a dark "cyber-security" theme with
// teal/green accents to evoke a modern security dashboard look.
// ============================================

import 'package:flutter/material.dart';

class AppColors {
  AppColors._(); // Private constructor — this class should not be instantiated

  // ── Background & Surface ──
  // Dark navy tones create a professional cybersecurity aesthetic
  static const Color background = Color(0xFF0A0E21);    // Deepest background
  static const Color surface = Color(0xFF1A1F38);        // Cards, dialogs
  static const Color surfaceLight = Color(0xFF252A42);   // Elevated cards, inputs

  // ── Primary Accent ──
  // Teal/cyan conveys security and technology
  static const Color primary = Color(0xFF00D4AA);        // Main accent (buttons, links)
  static const Color primaryDark = Color(0xFF00A88A);    // Pressed/active state
  static const Color primaryLight = Color(0xFF00F5C8);   // Highlights, glows

  // ── Secondary Accent ──
  static const Color secondary = Color(0xFF6C63FF);      // Purple for secondary actions

  // ── Risk Level Colors ──
  // Traffic-light pattern so users instantly understand severity
  static const Color safe = Color(0xFF00E676);           // Green — no risk
  static const Color warning = Color(0xFFFFB300);        // Amber — medium risk
  static const Color danger = Color(0xFFFF5252);         // Red — high risk
  static const Color critical = Color(0xFFD50000);       // Dark red — critical

  // ── Text ──
  static const Color textPrimary = Color(0xFFFFFFFF);    // White — headings
  static const Color textSecondary = Color(0xFFB0BEC5);  // Grey — body text
  static const Color textHint = Color(0xFF607D8B);       // Dark grey — hints, placeholders

  // ── Borders & Dividers ──
  static const Color cardBorder = Color(0xFF2A2F4A);
  static const Color divider = Color(0xFF1E2340);

  // ── Cyber Aliases ──
  static const Color cyberGreen = safe;
  static const Color cyberRed = danger;
  static const Color cyberBlue = Color(0xFF00E5FF);
  static const Color cyberPurple = secondary;
  static const Color backgroundDark = background;
  static const Color surfaceDark = surface;
  static const Color borderDark = cardBorder;
}
