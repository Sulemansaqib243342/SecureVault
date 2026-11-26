// ============================================
// VaultItemEditScreen — Add & Edit Vault Item
//
// WHY:
// Provides clean input forms for 3 distinct item types:
// 1. Login (Title, Username, Password, Website URL)
// 2. Payment Card (Cardholder, Number, Expiry, CVV)
// 3. Secure Note (Title, Encrypted Multiline Notes)
// Includes a one-tap trigger to open PasswordGeneratorSheet.
// ============================================

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:provider/provider.dart';

import '../../../core/constants/app_colors.dart';
import '../../../core/utils/password_generator.dart';
import '../models/vault_item.dart';
import '../providers/vault_provider.dart';
import '../widgets/password_generator_sheet.dart';

/// Formatter that automatically adds '/' for MM/YY expiry input
class _CardExpiryFormatter extends TextInputFormatter {
  @override
  TextEditingValue formatEditUpdate(TextEditingValue oldValue, TextEditingValue newValue) {
    var text = newValue.text.replaceAll('/', '');
    if (text.length > 4) text = text.substring(0, 4);

    final buffer = StringBuffer();
    for (int i = 0; i < text.length; i++) {
      buffer.write(text[i]);
      if (i == 1 && text.length > 2) buffer.write('/');
    }
    final formatted = buffer.toString();
    return TextEditingValue(
      text: formatted,
      selection: TextSelection.collapsed(offset: formatted.length),
    );
  }
}

/// Formatter that spaces card numbers into 4-digit blocks (XXXX XXXX XXXX XXXX)
class _CardNumberFormatter extends TextInputFormatter {
  @override
  TextEditingValue formatEditUpdate(TextEditingValue oldValue, TextEditingValue newValue) {
    var text = newValue.text.replaceAll(' ', '');
    if (text.length > 16) text = text.substring(0, 16);

    final buffer = StringBuffer();
    for (int i = 0; i < text.length; i++) {
      buffer.write(text[i]);
      if ((i + 1) % 4 == 0 && i + 1 != text.length) buffer.write(' ');
    }
    final formatted = buffer.toString();
    return TextEditingValue(
      text: formatted,
      selection: TextSelection.collapsed(offset: formatted.length),
    );
  }
}

class VaultItemEditScreen extends StatefulWidget {
  final VaultItem? itemToEdit; // Null if adding new item

  const VaultItemEditScreen({super.key, this.itemToEdit});

  @override
  State<VaultItemEditScreen> createState() => _VaultItemEditScreenState();
}

class _VaultItemEditScreenState extends State<VaultItemEditScreen> {
  late VaultItemType _selectedType;
  final _titleController = TextEditingController();

  // Login controllers
  final _usernameController = TextEditingController();
  final _passwordController = TextEditingController();
  final _urlController = TextEditingController();
  bool _obscurePassword = true;

  // Card controllers
  final _cardHolderController = TextEditingController();
  final _cardNumberController = TextEditingController();
  final _expiryController = TextEditingController();
  final _cvvController = TextEditingController();

  // Note controllers
  final _notesController = TextEditingController();

  bool _isSaving = false;

  @override
  void initState() {
    super.initState();
    final item = widget.itemToEdit;
    _selectedType = item?.type ?? VaultItemType.login;

    if (item != null) {
      _titleController.text = item.title;
      final data = item.decryptedData;
      if (data != null) {
        _usernameController.text = data.username ?? '';
        _passwordController.text = data.password ?? '';
        _urlController.text = data.websiteUrl ?? '';
        _cardHolderController.text = data.cardHolder ?? '';
        _cardNumberController.text = data.cardNumber ?? '';
        _expiryController.text = data.expiryDate ?? '';
        _cvvController.text = data.cvv ?? '';
        _notesController.text = data.notes ?? '';
      }
    }
  }

  @override
  void dispose() {
    _titleController.dispose();
    _usernameController.dispose();
    _passwordController.dispose();
    _urlController.dispose();
    _cardHolderController.dispose();
    _cardNumberController.dispose();
    _expiryController.dispose();
    _cvvController.dispose();
    _notesController.dispose();
    super.dispose();
  }

  Future<void> _handleSave() async {
    final title = _titleController.text.trim();
    if (title.isEmpty) {
      ScaffoldMessenger.of(context).showSnackBar(
        const SnackBar(content: Text('Please enter an item title'), backgroundColor: AppColors.danger),
      );
      return;
    }

    if (_selectedType == VaultItemType.creditCard) {
      final rawNum = _cardNumberController.text.replaceAll(' ', '');
      if (rawNum.isNotEmpty && (rawNum.length < 13 || rawNum.length > 19)) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Invalid Card Number: Must be between 13 and 16 digits'), backgroundColor: AppColors.danger),
        );
        return;
      }

      final exp = _expiryController.text.trim();
      if (exp.isNotEmpty) {
        final expRegex = RegExp(r'^(0[1-9]|1[0-2])\/([0-9]{2})$');
        if (!expRegex.hasMatch(exp)) {
          ScaffoldMessenger.of(context).showSnackBar(
            const SnackBar(content: Text('Invalid Expiry Date: Format must be MM/YY (Month 01-12)'), backgroundColor: AppColors.danger),
          );
          return;
        }
      }

      final cvv = _cvvController.text.trim();
      if (cvv.isNotEmpty && (cvv.length < 3 || cvv.length > 4)) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(content: Text('Invalid CVV: Security code must be 3 or 4 digits'), backgroundColor: AppColors.danger),
        );
        return;
      }
    } else if (_selectedType == VaultItemType.login) {
      var url = _urlController.text.trim();
      if (url.isNotEmpty && !url.startsWith('http://') && !url.startsWith('https://')) {
        url = 'https://$url';
        _urlController.text = url;
      }
    }

    setState(() => _isSaving = true);

    final vault = context.read<VaultProvider>();

    DecryptedVaultData data;
    switch (_selectedType) {
      case VaultItemType.login:
        data = DecryptedVaultData(
          username: _usernameController.text.trim(),
          password: _passwordController.text,
          websiteUrl: _urlController.text.trim(),
        );
        break;
      case VaultItemType.creditCard:
        data = DecryptedVaultData(
          cardHolder: _cardHolderController.text.trim(),
          cardNumber: _cardNumberController.text.replaceAll(' ', ''),
          expiryDate: _expiryController.text.trim(),
          cvv: _cvvController.text.trim(),
        );
        break;
      case VaultItemType.secureNote:
        data = DecryptedVaultData(
          notes: _notesController.text,
        );
        break;
    }

    if (widget.itemToEdit == null) {
      await vault.addItem(
        title: title,
        type: _selectedType,
        data: data,
      );
    } else {
      await vault.updateItem(
        id: widget.itemToEdit!.id,
        title: title,
        data: data,
      );
    }

    if (mounted) {
      Navigator.pop(context);
    }
  }

  @override
  Widget build(BuildContext context) {
    final isEditing = widget.itemToEdit != null;

    return Scaffold(
      backgroundColor: AppColors.background,
      appBar: AppBar(
        title: Text(isEditing ? 'Edit Item' : 'New Vault Item'),
        actions: [
          TextButton(
            onPressed: _isSaving ? null : _handleSave,
            child: _isSaving
                ? const SizedBox(
                    width: 18,
                    height: 18,
                    child: CircularProgressIndicator(strokeWidth: 2, color: AppColors.primary),
                  )
                : const Text('SAVE', style: TextStyle(color: AppColors.primary, fontWeight: FontWeight.bold)),
          ),
        ],
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(20),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            // Item Type Segmented Selector (only when creating new)
            if (!isEditing) ...[
              SegmentedButton<VaultItemType>(
                segments: const [
                  ButtonSegment(value: VaultItemType.login, icon: Icon(Icons.login), label: Text('Login')),
                  ButtonSegment(value: VaultItemType.creditCard, icon: Icon(Icons.credit_card), label: Text('Card')),
                  ButtonSegment(value: VaultItemType.secureNote, icon: Icon(Icons.note), label: Text('Note')),
                ],
                selected: {_selectedType},
                onSelectionChanged: (set) => setState(() => _selectedType = set.first),
                style: ButtonStyle(
                  backgroundColor: WidgetStateProperty.resolveWith((states) {
                    return states.contains(WidgetState.selected)
                        ? AppColors.primary.withValues(alpha: 0.2)
                        : AppColors.surfaceLight;
                  }),
                ),
              ),
              const SizedBox(height: 20),
            ],

            // Item Title
            TextField(
              controller: _titleController,
              decoration: InputDecoration(
                labelText: 'Title',
                hintText: _selectedType == VaultItemType.login
                    ? 'e.g. Google, GitHub, Netflix'
                    : _selectedType == VaultItemType.creditCard
                        ? 'e.g. Meezan Visa, JazzCash Card'
                        : 'e.g. Wi-Fi Keys, Secret Recovery Seed',
                prefixIcon: const Icon(Icons.title, color: AppColors.textHint),
              ),
            ),
            const SizedBox(height: 16),

            // Dynamic fields based on type
            if (_selectedType == VaultItemType.login) ...[
              _buildLoginFields(),
            ] else if (_selectedType == VaultItemType.creditCard) ...[
              _buildCardFields(),
            ] else if (_selectedType == VaultItemType.secureNote) ...[
              _buildNoteFields(),
            ],
          ],
        ),
      ),
    );
  }

  Widget _buildLoginFields() {
    final strength = PasswordStrengthMeter.evaluate(_passwordController.text);

    return Column(
      children: [
        TextField(
          controller: _usernameController,
          decoration: const InputDecoration(
            labelText: 'Username / Email',
            prefixIcon: Icon(Icons.person_outline, color: AppColors.textHint),
          ),
        ),
        const SizedBox(height: 16),
        TextField(
          controller: _passwordController,
          obscureText: _obscurePassword,
          onChanged: (val) => setState(() {}),
          decoration: InputDecoration(
            labelText: 'Password',
            prefixIcon: const Icon(Icons.lock_outline, color: AppColors.textHint),
            suffixIcon: Row(
              mainAxisSize: MainAxisSize.min,
              children: [
                IconButton(
                  icon: const Icon(Icons.auto_awesome, color: AppColors.primary),
                  tooltip: 'Generate Strong Password',
                  onPressed: () async {
                    final generated = await PasswordGeneratorSheet.show(context);
                    if (generated != null) {
                      setState(() => _passwordController.text = generated);
                    }
                  },
                ),
                IconButton(
                  icon: Icon(
                    _obscurePassword ? Icons.visibility_off : Icons.visibility,
                    color: AppColors.textHint,
                  ),
                  onPressed: () => setState(() => _obscurePassword = !_obscurePassword),
                ),
              ],
            ),
          ),
        ),
        if (_passwordController.text.isNotEmpty) ...[
          const SizedBox(height: 8),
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
              minHeight: 5,
            ),
          ),
        ],
        const SizedBox(height: 16),
        TextField(
          controller: _urlController,
          decoration: const InputDecoration(
            labelText: 'Website URL',
            hintText: 'https://...',
            prefixIcon: Icon(Icons.link, color: AppColors.textHint),
          ),
        ),
      ],
    );
  }

  Widget _buildCardFields() {
    return Column(
      children: [
        TextField(
          controller: _cardHolderController,
          decoration: const InputDecoration(
            labelText: 'Cardholder Name',
            prefixIcon: Icon(Icons.person_outline, color: AppColors.textHint),
          ),
        ),
        const SizedBox(height: 16),
        TextField(
          controller: _cardNumberController,
          keyboardType: TextInputType.number,
          inputFormatters: [
            FilteringTextInputFormatter.digitsOnly,
            _CardNumberFormatter(),
          ],
          decoration: const InputDecoration(
            labelText: 'Card Number',
            hintText: '•••• •••• •••• ••••',
            prefixIcon: Icon(Icons.credit_card, color: AppColors.textHint),
          ),
        ),
        const SizedBox(height: 16),
        Row(
          children: [
            Expanded(
              child: TextField(
                controller: _expiryController,
                keyboardType: TextInputType.number,
                inputFormatters: [
                  FilteringTextInputFormatter.digitsOnly,
                  _CardExpiryFormatter(),
                ],
                decoration: const InputDecoration(
                  labelText: 'Expiry (MM/YY)',
                  hintText: '12/28',
                ),
              ),
            ),
            const SizedBox(width: 16),
            Expanded(
              child: TextField(
                controller: _cvvController,
                keyboardType: TextInputType.number,
                obscureText: true,
                inputFormatters: [
                  FilteringTextInputFormatter.digitsOnly,
                  LengthLimitingTextInputFormatter(4),
                ],
                decoration: const InputDecoration(
                  labelText: 'CVV',
                  hintText: '•••',
                ),
              ),
            ),
          ],
        ),
      ],
    );
  }

  Widget _buildNoteFields() {
    return TextField(
      controller: _notesController,
      maxLines: 8,
      decoration: const InputDecoration(
        labelText: 'Secure Notes',
        hintText: 'Write secret notes, recovery keys, or PINs here...',
        alignLabelWithHint: true,
      ),
    );
  }
}
