// ============================================
// PasswordGeneratorSheet — Interactive Generator Modal
//
// WHY:
// Users need strong, unguessable passwords. This modal allows
// generating random passwords up to 32 characters with customizable
// character sets, showing the strength rating in real time.
// ============================================

import 'package:flutter/material.dart';
import '../../../core/constants/app_colors.dart';
import '../../../core/utils/clipboard_manager.dart';
import '../../../core/utils/password_generator.dart';

class PasswordGeneratorSheet extends StatefulWidget {
  final ValueChanged<String>? onSelectPassword;

  const PasswordGeneratorSheet({super.key, this.onSelectPassword});

  static Future<String?> show(BuildContext context) {
    return showModalBottomSheet<String>(
      context: context,
      isScrollControlled: true,
      backgroundColor: AppColors.surface,
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(24)),
      ),
      builder: (context) => const PasswordGeneratorSheet(),
    );
  }

  @override
  State<PasswordGeneratorSheet> createState() => _PasswordGeneratorSheetState();
}

class _PasswordGeneratorSheetState extends State<PasswordGeneratorSheet> {
  int _length = 16;
  bool _includeUpper = true;
  bool _includeLower = true;
  bool _includeNumbers = true;
  bool _includeSymbols = true;

  late String _generatedPassword;

  @override
  void initState() {
    super.initState();
    _regenerate();
  }

  void _regenerate() {
    setState(() {
      _generatedPassword = PasswordGenerator.generate(
        length: _length,
        includeUppercase: _includeUpper,
        includeLowercase: _includeLower,
        includeNumbers: _includeNumbers,
        includeSymbols: _includeSymbols,
      );
    });
  }

  @override
  Widget build(BuildContext context) {
    final strength = PasswordStrengthMeter.evaluate(_generatedPassword);

    return Padding(
      padding: EdgeInsets.only(
        left: 20,
        right: 20,
        top: 20,
        bottom: MediaQuery.of(context).viewInsets.bottom + 24,
      ),
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          // Drag handle
          Center(
            child: Container(
              width: 40,
              height: 4,
              decoration: BoxDecoration(
                color: AppColors.textHint,
                borderRadius: BorderRadius.circular(2),
              ),
            ),
          ),
          const SizedBox(height: 16),

          const Text(
            'Password Generator',
            style: TextStyle(
              fontSize: 20,
              fontWeight: FontWeight.bold,
              color: AppColors.textPrimary,
            ),
          ),
          const SizedBox(height: 16),

          // Generated Password Display Card
          Container(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 14),
            decoration: BoxDecoration(
              color: AppColors.surfaceLight,
              borderRadius: BorderRadius.circular(12),
              border: Border.all(color: AppColors.cardBorder),
            ),
            child: Row(
              children: [
                Expanded(
                  child: Text(
                    _generatedPassword,
                    style: const TextStyle(
                      fontSize: 16,
                      fontWeight: FontWeight.bold,
                      letterSpacing: 1.2,
                      color: AppColors.primary,
                      fontFamily: 'monospace',
                    ),
                  ),
                ),
                IconButton(
                  icon: const Icon(Icons.refresh, color: AppColors.primary),
                  tooltip: 'Regenerate',
                  onPressed: _regenerate,
                ),
                IconButton(
                  icon: const Icon(Icons.copy, color: AppColors.textSecondary),
                  tooltip: 'Copy',
                  onPressed: () {
                    ClipboardManager.copyWithAutoClear(_generatedPassword);
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(
                        content: Text('Password copied! Clipboard clears in 30s'),
                        duration: Duration(seconds: 2),
                      ),
                    );
                  },
                ),
              ],
            ),
          ),
          const SizedBox(height: 8),

          // Strength indicator bar
          ClipRRect(
            borderRadius: BorderRadius.circular(4),
            child: LinearProgressIndicator(
              value: strength.score,
              backgroundColor: AppColors.surfaceLight,
              valueColor: AlwaysStoppedAnimation<Color>(
                strength.percentage >= 70
                    ? AppColors.safe
                    : strength.percentage >= 40
                        ? AppColors.warning
                        : AppColors.danger,
              ),
              minHeight: 6,
            ),
          ),
          const SizedBox(height: 4),
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              Text(
                'Strength: ${strength.percentage}%',
                style: const TextStyle(color: AppColors.textHint, fontSize: 12),
              ),
              Text(
                strength.feedback,
                style: TextStyle(
                  color: strength.percentage >= 70
                      ? AppColors.safe
                      : strength.percentage >= 40
                          ? AppColors.warning
                          : AppColors.danger,
                  fontSize: 12,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ],
          ),
          const SizedBox(height: 20),

          // Length Slider
          Row(
            mainAxisAlignment: MainAxisAlignment.spaceBetween,
            children: [
              const Text(
                'Password Length',
                style: TextStyle(color: AppColors.textPrimary, fontWeight: FontWeight.w500),
              ),
              Text(
                '$_length characters',
                style: const TextStyle(color: AppColors.primary, fontWeight: FontWeight.bold),
              ),
            ],
          ),
          Slider(
            value: _length.toDouble(),
            min: 8,
            max: 32,
            divisions: 24,
            activeColor: AppColors.primary,
            inactiveColor: AppColors.surfaceLight,
            onChanged: (val) {
              setState(() => _length = val.toInt());
              _regenerate();
            },
          ),
          const SizedBox(height: 12),

          // Option Checkboxes
          Wrap(
            spacing: 8,
            runSpacing: 4,
            children: [
              _buildFilterChip('A-Z Uppercase', _includeUpper, (val) {
                setState(() => _includeUpper = val);
                _regenerate();
              }),
              _buildFilterChip('a-z Lowercase', _includeLower, (val) {
                setState(() => _includeLower = val);
                _regenerate();
              }),
              _buildFilterChip('0-9 Numbers', _includeNumbers, (val) {
                setState(() => _includeNumbers = val);
                _regenerate();
              }),
              _buildFilterChip('!@# Symbols', _includeSymbols, (val) {
                setState(() => _includeSymbols = val);
                _regenerate();
              }),
            ],
          ),
          const SizedBox(height: 24),

          // Action Button
          SizedBox(
            width: double.infinity,
            child: ElevatedButton(
              onPressed: () {
                Navigator.pop(context, _generatedPassword);
              },
              child: const Text('Use This Password'),
            ),
          ),
        ],
      ),
    );
  }

  Widget _buildFilterChip(String label, bool value, ValueChanged<bool> onChanged) {
    return FilterChip(
      label: Text(label),
      selected: value,
      onSelected: (selected) {
        // Prevent deselecting everything
        if (!selected &&
            !_includeUpper &&
            !_includeLower &&
            !_includeNumbers &&
            !_includeSymbols) {
          return;
        }
        onChanged(selected);
      },
      selectedColor: AppColors.primary.withValues(alpha: 0.2),
      checkmarkColor: AppColors.primary,
      labelStyle: TextStyle(
        color: value ? AppColors.primary : AppColors.textSecondary,
        fontSize: 12,
      ),
      backgroundColor: AppColors.surfaceLight,
      shape: RoundedRectangleBorder(
        borderRadius: BorderRadius.circular(8),
        side: BorderSide(
          color: value ? AppColors.primary : AppColors.cardBorder,
        ),
      ),
    );
  }
}
