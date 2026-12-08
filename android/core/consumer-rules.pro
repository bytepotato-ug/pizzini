# JNA (libjnidispatch.so) calls back into Java by class, method and field name (Native, Pointer, Structure, Callback,
# CallbackReference, the ptr and win32 subpackages, ...), and finds structure fields and callbacks by reflection. The
# UniFFI bindings rely on all of it. Without these rules R8 strips or renames them in a release app.
# JNA's FAQ names com.sun.jna.* only; the subpackages (ptr, win32) are reached from native code too, hence **.
-dontwarn java.awt.**
-keep class com.sun.jna.** { *; }
-keep class * implements com.sun.jna.** { *; }
-keepclassmembers class * extends com.sun.jna.** { public *; }

# The generated bindings: Structure subclasses (RustBuffer, ForeignBytes, callback vtables) are read field by field,
# and every function is bound by name through Native.register/Library proxies.
-keep class app.pizzini.ffi.** { *; }
-keep interface app.pizzini.ffi.** { *; }
