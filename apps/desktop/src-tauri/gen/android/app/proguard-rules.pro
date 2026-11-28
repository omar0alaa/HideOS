# Add project specific ProGuard rules here.
# You can control the set of applied configuration files using the
# proguardFiles setting in build.gradle.
#
# For more details, see
#   http://developer.android.com/guide/developing/tools/proguard.html

# If your project uses WebView with JS, uncomment the following
# and specify the fully qualified class name to the JavaScript interface
# class:
#-keepclassmembers class fqcn.of.javascript.interface.for.webview {
#   public *;
#}

# Uncomment this to preserve the line number information for
# debugging stack traces.
#-keepattributes SourceFile,LineNumberTable

# If you keep the line number information, uncomment this to
# hide the original source file name.
#-renamesourcefileattribute SourceFile
# Android autofill: the Rust library's JNI functions are looked up by these
# names (src/autofill/android.rs).
-keep class com.hideos.app.autofill.VaultBridge {
    native <methods>;
}

# QR scanner (tauri-plugin-barcode-scanner): ML Kit finds its components by
# class name at runtime (MlKitComponentDiscoveryService), which R8 can't see.
# Without these, InputImage.fromMediaImage crashes on the first camera frame.
-keep class com.google.mlkit.** { *; }
-keep class com.google.android.gms.internal.mlkit_vision_** { *; }
-keep class * implements com.google.firebase.components.ComponentRegistrar { *; }
-keep class com.google.android.datatransport.** { *; }
-keep class app.tauri.barcodescanner.** { *; }
