buildscript {
    repositories {
        mavenCentral()
    }
    dependencies {
        // AGP 9.5.1 has Kotlin built in and defaults to 2.2.10 (kotlin-gradle-plugin 2.2.10 in its POM). The Compose libraries
        // of gradle/libs.versions.toml are compiled with a newer Kotlin, which 2.2.10 cannot read, so the plugin on the build
        // classpath is raised. Keep this version equal to `kotlin` in the catalog (the catalog is not visible in this block).
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.21")
    }
}

plugins {
    alias(libs.plugins.android.library) apply false
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.compose) apply false
}
