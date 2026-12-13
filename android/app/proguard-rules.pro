# Keep WireGuard JNI native hooks intact
-keep class com.wireguard.android.backend.GoBackend { *; }
-keep class com.wireguard.android.backend.GoBackend$* { *; }

# Keep kotlinx.serialization models
-keepattributes *Annotation*, InnerClasses
-dontnote kotlinx.serialization.AnnotationsKt
-keepclassmembers class kotlinx.serialization.json.** {
    *** Companion;
}
-keepclasseswithmembers class kotlinx.serialization.json.** {
    kotlinx.serialization.KSerializer serializer(...);
}
-keep,includedescriptorclasses class com.veilvpn.android.model.**$$serializer { *; }
-keepclassmembers class com.veilvpn.android.model.** {
    *** Companion;
}
-keepclasseswithmembers class com.veilvpn.android.model.** {
    kotlinx.serialization.KSerializer serializer(...);
}

# BouncyCastle crypto classes used by VeilTLS v1
-keep class org.bouncycastle.crypto.** { *; }
-dontwarn org.bouncycastle.**

# Strip verbose/debug/info logs from release builds
-assumenosideeffects class android.util.Log {
    public static *** v(...);
    public static *** d(...);
    public static *** i(...);
}
