# R8 rules of the app (release). Template: workspace/vorlagen/android-r8.
# The libraries carry their own rules. JNA and the UniFFI bindings (app.pizzini.ffi) are kept by core/consumer-rules.pro,
# which applies to this app as well. This file holds only what the app itself needs.

# Line numbers in crash reports (the mapping file belongs with every uploaded bundle).
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Enums may be stored or compared by name and must keep their names across updates.
-keepclassmembers enum app.pizzini.android.** { *; }

# The app has no kotlinx.serialization, Room, WorkManager, ML Kit or Firebase (NoDirectNetworkTest guards the list of
# libraries); the corresponding template blocks are left out on purpose.
