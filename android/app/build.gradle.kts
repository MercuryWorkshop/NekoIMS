import java.text.SimpleDateFormat
import java.util.Date

plugins {
    id("com.android.application")
}

android {
    namespace = "org.nekoims.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "org.nekoims.android"
        minSdk = 29  // AAudio, transport-mode IpSecManager
        targetSdk = 35
        versionCode = 1
        versionName = "0.1.0"
        ndk { abiFilters += listOf("arm64-v8a", "armeabi-v7a") }
        // Shown in the app and its shared log: which build a tester runs.
        buildConfigField("String", "BUILD_TIME", "\"" +
                SimpleDateFormat("yyyy-MM-dd HH:mm").format(Date()) + "\"")
    }

    // libnekoims.so comes from ../build-native.sh (the top-level CMake
    // project, which fetches and builds baresip and the rest).

    signingConfigs {
        // AOSP's public platform test key (keys/make-platform-keystore.sh),
        // for test-keys builds only.
        create("platform") {
            storeFile = file("../keys/platform.p12")
            storePassword = "android"
            keyAlias = "platform"
            keyPassword = "android"
        }
    }

    flavorDimensions += "privilege"
    productFlavors {
        // Runs as android.uid.system (src/system/AndroidManifest.xml):
        // ModemManager, netd, NetworkAgent and the SIM without root.
        create("system") {
            dimension = "privilege"
            signingConfig = signingConfigs.getByName("platform")
        }
        // An ordinary app that uses su for what needs privilege.
        create("user") {
            dimension = "privilege"
            applicationIdSuffix = ".user"
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    buildTypes {
        getByName("debug") {
            // Keep the flavor's signing (debug would override it).
            signingConfig = null
        }
        getByName("release") {
            isMinifyEnabled = false
        }
    }

    buildFeatures { buildConfig = true }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs { useLegacyPackaging = false }
    }

    sourceSets {
        getByName("main") {
            // Carrier bundles, picked by IMSI like tools/mkconfig.py does.
            assets.srcDir("../../carrier-bundles")
        }
    }
}

dependencies {
    compileOnly(project(":stubs"))
}
