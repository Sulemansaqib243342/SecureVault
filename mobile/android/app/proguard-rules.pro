# Keep SecureVault native Android classes, platform channels, and AutofillService
-keep class com.securevault.secure_vault.** { *; }
-keepclassmembers class com.securevault.secure_vault.** { *; }

# Keep Flutter embedding & plugins
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-keep class io.flutter.embedding.** { *; }

# Suppress R8 warnings for optional Play Core deferred components unused by this app
-dontwarn com.google.android.play.core.**
