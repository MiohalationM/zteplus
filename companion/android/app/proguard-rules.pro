# Keep gomobile runtime classes and JNI hooks intact.
-keep class go.** { *; }
-keep interface go.** { *; }
-keep class io.zteplus.core.** { *; }
-keep interface io.zteplus.core.** { *; }

# Keep Kotlin/Java implementations of gomobile callback interfaces.
-keep class * implements io.zteplus.core.mobile.ActivityListener { *; }
-keep class * implements io.zteplus.core.mobile.ProgressListener { *; }

# Preserve native method signatures across all classes.
-keepclasseswithmembernames,includedescriptorclasses class * {
    native <methods>;
}

# Preserve WebView JavaScript bridge methods exposed to loopback UI.
-keepattributes *Annotation*
-keepclassmembers class * {
    @android.webkit.JavascriptInterface <methods>;
}
