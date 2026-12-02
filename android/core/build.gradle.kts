import org.gradle.api.tasks.testing.logging.TestExceptionFormat

plugins {
    alias(libs.plugins.android.library)
}

// Rust output: android/build-rust.sh writes the Kotlin bindings, the Android
// .so files and the host library here.
val rustOut = layout.buildDirectory.dir("rust")
val repoRoot = rootProject.projectDir.parentFile

// A release task selects the release profile of Cargo; -PrustProfile=debug or
// =release overrides.
val rustRelease: Boolean = (findProperty("rustProfile") as String?)?.let { it == "release" }
    ?: gradle.startParameter.taskNames.any { it.contains("release", ignoreCase = true) }

val buildRust = tasks.register<Exec>("buildRust") {
    group = "build"
    description = "Builds libpizzini_ffi for the host and Android and generates the Kotlin bindings."
    workingDir = repoRoot
    val args = mutableListOf("bash", "android/build-rust.sh")
    if (rustRelease) args += "--release"
    if (findProperty("rustArti") == "true") args += "--arti"
    commandLine(args)
    // Cargo does its own up-to-date checks; always run it, it is a no-op when nothing changed.
    outputs.upToDateWhen { false }
}

android {
    namespace = "app.pizzini.core"
    compileSdk = 36

    defaultConfig {
        minSdk = 29
        consumerProguardFiles("consumer-rules.pro")
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    sourceSets {
        getByName("main") {
            kotlin.directories.add(rustOut.get().dir("kotlin").asFile.absolutePath)
            jniLibs.directories.add(rustOut.get().dir("jniLibs").asFile.absolutePath)
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    testOptions {
        unitTests.all { test ->
            test.dependsOn(buildRust)
            test.systemProperty("jna.library.path", rustOut.get().dir("host").asFile.absolutePath)
            test.systemProperty("pizzini.repo.root", repoRoot.absolutePath)
            test.systemProperty("pizzini.arti", (findProperty("rustArti") ?: "false").toString())
            // The relay binary the client tests start (build-rust.sh builds it, debug profile, host).
            val cargoTarget = System.getenv("CARGO_TARGET_DIR") ?: repoRoot.resolve("target").absolutePath
            test.systemProperty("pizzini.relay.bin", File(cargoTarget, "debug/pizzini-relay").absolutePath)
            test.testLogging {
                events("passed", "failed", "skipped")
                exceptionFormat = TestExceptionFormat.FULL
            }
        }
    }
}

tasks.named("preBuild") { dependsOn(buildRust) }

dependencies {
    // `@aar` for the device (ships libjnidispatch.so); the plain jar on the JVM test classpath.
    implementation("net.java.dev.jna:jna:${libs.versions.jna.get()}@aar")
    // The generated bindings use coroutines for the async methods of the client (suspend functions).
    implementation(libs.coroutines.core)
    testImplementation(libs.jna)
    testImplementation(libs.junit)
}
