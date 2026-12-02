# JNA looks up its callback and structure classes by reflection; the UniFFI
# bindings rely on it. Without these rules R8 strips them in a release app.
-dontwarn java.awt.*
-keep class com.sun.jna.* { *; }
-keepclassmembers class * extends com.sun.jna.* { public *; }
-keep class app.pizzini.ffi.** { *; }
