// ============================================
// ClipboardManager — Secure Clipboard with 30s Auto-Clear
//
// WHY:
// Android clipboard buffer is readable by any foreground app.
// If a user copies a password and leaves it in clipboard, malicious
// apps or keyboards could read it. We start a 30-second countdown
// and automatically wipe the clipboard if it still holds that string.
// ============================================

import 'dart:async';
import 'package:flutter/services.dart';

class ClipboardManager {
  ClipboardManager._();

  static Timer? _clearTimer;
  static String? _lastCopiedValue;

  /// Copies text to clipboard and starts a 30-second auto-clear timer
  static Future<void> copyWithAutoClear(String text, {int timeoutSeconds = 30}) async {
    _clearTimer?.cancel();
    _lastCopiedValue = text;

    await Clipboard.setData(ClipboardData(text: text));

    _clearTimer = Timer(Duration(seconds: timeoutSeconds), () async {
      // Check if clipboard still holds the same copied string
      final data = await Clipboard.getData(Clipboard.kTextPlain);
      if (data?.text == _lastCopiedValue) {
        await Clipboard.setData(const ClipboardData(text: ''));
        _lastCopiedValue = null;
      }
    });
  }

  /// Cancels any active timer and clears immediately
  static Future<void> clearImmediately() async {
    _clearTimer?.cancel();
    _clearTimer = null;
    _lastCopiedValue = null;
    await Clipboard.setData(const ClipboardData(text: ''));
  }
}
