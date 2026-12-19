import java.io.FileInputStream
import java.util.Properties

val keystorePropertiesFile = rootProject.file("keystore.properties")
val keystoreProperties = Properties().apply {
    if (keystorePropertiesFile.exists()) {
        load(FileInputStream(keystorePropertiesFile))
    }
}

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.kotlin.serialization)
}

android {
    namespace = "com.agepony.app"
    compileSdk {
        version = release(36) {
            minorApiLevel = 1
        }
    }

    // Pinned so F-Droid's build server, which installs the NDK the recipe names (ndk: r28c),
    // and the Mac build use the same one; r28c is 28.2.13676358.
    ndkVersion = "28.2.13676358"

    defaultConfig {
        applicationId = "com.agepony.app"
        minSdk = 26
        targetSdk = 36
        versionCode = 24
        versionName = "5.4.0"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
    }

    signingConfigs {
        create("release") {
            if (keystorePropertiesFile.exists()) {
                storeFile = rootProject.file(keystoreProperties.getProperty("storeFile"))
                storePassword = keystoreProperties.getProperty("storePassword")
                keyAlias = keystoreProperties.getProperty("keyAlias")
                keyPassword = keystoreProperties.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        release {
            // Only sign when keystore.properties is actually present. Assigning the config
            // unconditionally made packageRelease fail with 'SigningConfig "release" is missing
            // required property "storeFile"' in any tree without the keystore — a clean clone,
            // a CI checkout, or F-Droid's clean room. Leaving it unset there produces an
            // unsigned APK, which is what those builds want and what the README already claims.
            if (keystorePropertiesFile.exists()) {
                signingConfig = signingConfigs.getByName("release")
            }
            // Do not embed git VCS metadata in the APK. F-Droid's clean-room build has no
            // git context, so an embedded revision breaks reproducible-build verification.
            vcsInfo {
                include = false
            }
            // R8 shrinking, optimization and obfuscation for release (both flavors). Keep rules,
            // and why each one exists, are in proguard-rules.pro. R8 output is deterministic for
            // the same inputs and toolchain, so reproducible (F-Droid) builds are unaffected; the
            // mapping file stays in build/outputs/mapping/ and is not embedded in the APK.
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
    }

    // Product flavors keep the proprietary Google Play In-App Review library out of the
    // F-Droid build. The `play` flavor (Google Play) includes it; the `foss` flavor
    // (F-Droid) has no Google dependencies. Flavor source sets under src/play and src/foss
    // each provide the matching com.agepony.app.review.ReviewPrompt implementation.
    flavorDimensions += "store"
    productFlavors {
        create("play") {
            dimension = "store"
            isDefault = true
        }
        create("foss") {
            dimension = "store"
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
        isCoreLibraryDesugaringEnabled = true
    }

    // Strip the Google dependency-metadata blob from the APK. It is a known
    // F-Droid reproducibility culprit and embeds a proprietary metadata section.
    dependenciesInfo {
        includeInApk = false
        includeInBundle = false
    }

    buildFeatures {
        compose = true
    }

    // 5.4.0: scrypt's memory-hard part in C (src/main/cpp), so a secret key written by minisign,
    // which needs a 1 GiB block, can be opened outside the Java heap.
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
}

kotlin {
    compilerOptions {
        jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
    }
}

dependencies {
    coreLibraryDesugaring("com.android.tools:desugar_jdk_libs:2.1.5")
    implementation(project(":agepony-core"))
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.foundation)
    implementation(libs.androidx.compose.material.icons.core)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    implementation(libs.kotlinx.serialization.json)
    implementation(libs.androidx.biometric)
    // Per-app language picker (Settings, Language): AppCompat persists the choice and applies it on API 26 to 32.
    implementation(libs.androidx.appcompat)
    implementation(libs.androidx.fragment)
    implementation(libs.androidx.camera.core)
    implementation(libs.androidx.camera.camera2)
    implementation(libs.androidx.camera.lifecycle)
    implementation(libs.androidx.camera.view)
    implementation(libs.zxing.core)
    implementation(libs.okhttp)
    // Google Play In-App Review — proprietary, so it's scoped to the `play` flavor only
    // and never enters the `foss` (F-Droid) build.
    "playImplementation"(libs.play.review)
    testImplementation(libs.junit)
    testImplementation("org.bouncycastle:bcprov-jdk18on:1.78.1")
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
