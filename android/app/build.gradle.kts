import org.gradle.api.tasks.testing.logging.TestExceptionFormat
import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

val repoRoot = rootProject.projectDir.parentFile

// Upload key for Google Play (Play App Signing signs what users get). Never in the repository:
// ~/.pizzini-android/keystore.properties (storeFile, storePassword, keyAlias, keyPassword) or the path in
// PIZZINI_KEYSTORE_PROPERTIES. Without the file (CI, any other machine) the release stays unsigned, as before.
val keystoreProps = Properties().also { props ->
    val f = File(System.getenv("PIZZINI_KEYSTORE_PROPERTIES") ?: (System.getProperty("user.home") + "/.pizzini-android/keystore.properties"))
    if (f.isFile) f.inputStream().use { props.load(it) }
}

// What the app bundles from the repository root, copied at build time so the APK always carries the log and the operator
// keys of the commit it was built from: the transparency log (docs/PROTOCOL.md 15) and the two operator public keys
// (Ed25519 and SLH-DSA). The relay status check compares against these; there is no network fetch (docs/ANDROID-APP.md).
val bundledAssets = layout.buildDirectory.dir("generated/pizzini-assets")
val syncBundledAssets = tasks.register<Sync>("syncBundledAssets") {
    from(repoRoot) {
        include("transparency-log.ndjson", "operator-key.pub.pem", "operator-key-slh-dsa.pub.pem")
    }
    into(bundledAssets.map { it.dir("trust") })
}

android {
    namespace = "app.pizzini.android"
    compileSdk = 37

    defaultConfig {
        // Same family name as the iOS bundle id (com.bytepotato.pizzini).
        applicationId = "com.bytepotato.pizzini"
        minSdk = 29
        targetSdk = 36
        versionCode = 6
        versionName = "1.0"
        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    // Two builds of the same app. "play" sells the one-time purchase through Google Play; "foss" has no billing library and
    // locks nothing (F-Droid, own builds, the reproducible APK of CI). Only src/play and src/foss differ.
    flavorDimensions += "store"
    productFlavors {
        create("foss") {
            dimension = "store"
            isDefault = true
        }
        create("play") { dimension = "store" }
    }

    sourceSets {
        getByName("main") {
            assets.directories.add(bundledAssets.get().asFile.absolutePath)
        }
    }

    signingConfigs {
        if (keystoreProps.getProperty("storeFile") != null) {
            create("upload") {
                storeFile = File(keystoreProps.getProperty("storeFile"))
                storePassword = keystoreProps.getProperty("storePassword")
                keyAlias = keystoreProps.getProperty("keyAlias")
                keyPassword = keystoreProps.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // R8 shrinks, renames and optimizes the release (house rule since 2026-12-08). Switch it off only to narrow down
            // a problem: -Pr8=false. Rules: proguard-rules.pro here and core/consumer-rules.pro (JNA, UniFFI bindings).
            // Signed only where the upload key file exists (see keystoreProps above); the key is never in this repository.
            val r8 = providers.gradleProperty("r8").orNull != "false"
            isMinifyEnabled = r8
            isShrinkResources = r8
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("upload")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures {
        compose = true
        buildConfig = true
    }

    // Reproducible, F-Droid friendly output: no dependency metadata block (it is signed into the APK and lists every
    // library), native libraries stored uncompressed and page aligned.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }
    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
        resources {
            excludes += setOf("/META-INF/{AL2.0,LGPL2.1}", "/META-INF/versions/**", "DebugProbesKt.bin", "kotlin-tooling-metadata.json")
        }
    }

    lint {
        // Lint needs a second set of downloaded artifacts that dependency verification would have to pin as well; CI runs
        // the unit tests and the instrumented tests instead.
        checkReleaseBuilds = false
        abortOnError = false
    }

    testOptions {
        unitTests {
            isReturnDefaultValues = true
            all { test ->
                test.dependsOn(":core:buildRust")
                val rustHost = project(":core").layout.buildDirectory.dir("rust/host").get().asFile.absolutePath
                test.systemProperty("jna.library.path", rustHost)
                test.systemProperty("pizzini.repo.root", repoRoot.absolutePath)
                test.systemProperty("pizzini.app.dir", projectDir.absolutePath)
                // The relay binary the engine tests start (build-rust.sh builds it, debug profile, host).
                val cargoTarget = System.getenv("CARGO_TARGET_DIR") ?: repoRoot.resolve("target").absolutePath
                test.systemProperty("pizzini.relay.bin", File(cargoTarget, "debug/pizzini-relay").absolutePath)
                test.testLogging {
                    events("passed", "failed", "skipped")
                    exceptionFormat = TestExceptionFormat.FULL
                }
            }
        }
    }
}

tasks.matching { it.name.matches(Regex("merge.*Assets")) || it.name.matches(Regex("lintVital.*")) }.configureEach {
    dependsOn(syncBundledAssets)
}

dependencies {
    implementation(project(":core"))
    // Native.detach in RollbackCounterFile (nested callbacks from the core). The same AAR the core already ships.
    implementation("net.java.dev.jna:jna:${libs.versions.jna.get()}@aar")
    implementation(libs.coroutines.core)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)

    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
    "playImplementation"(libs.billing)

    testImplementation(libs.junit)
    testImplementation(libs.coroutines.test)
    testImplementation(libs.jna)

    androidTestImplementation(libs.androidx.test.runner)
    androidTestImplementation(libs.androidx.test.ext.junit)
    androidTestImplementation(libs.coroutines.test)
    androidTestImplementation(libs.junit)
}
