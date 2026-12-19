plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val configuredAbis: List<String> = providers.gradleProperty("zteplusAbis")
    .map { raw ->
        raw.split(",")
            .map { it.trim() }
            .filter { it.isNotEmpty() }
    }
    .getOrElse(listOf("arm64-v8a"))
    .ifEmpty { listOf("arm64-v8a") }

val resolvedVersionName: String = providers.gradleProperty("zteplusVersion")
    .orElse(providers.environmentVariable("ANDROID_VERSION_NAME"))
    .map { it.trim().ifEmpty { "1.1.0" } }
    .getOrElse("1.1.0")

val resolvedVersionCode: Int = providers.gradleProperty("zteplusVersionCode")
    .orElse(providers.environmentVariable("ANDROID_VERSION_CODE"))
    .map { raw -> raw.trim().toIntOrNull()?.takeIf { it > 0 } ?: 10100 }
    .getOrElse(10100)

val releaseKeystorePath: String = System.getenv("ANDROID_KEYSTORE_PATH")?.trim().orEmpty()
val hasReleaseSigning: Boolean = releaseKeystorePath.isNotEmpty()

android {
    namespace = "io.zteplus.companion"
    compileSdk = 35

    defaultConfig {
        applicationId = "io.zteplus.companion"
        minSdk = 26
        targetSdk = 35
        versionCode = resolvedVersionCode
        versionName = resolvedVersionName

        ndk {
            abiFilters += configuredAbis
        }
    }

    buildFeatures {
        buildConfig = true
    }

    signingConfigs {
        if (hasReleaseSigning) {
            create("release") {
                storeFile = file(releaseKeystorePath)
                storePassword = System.getenv("ANDROID_KEYSTORE_PASSWORD").orEmpty()
                keyAlias = System.getenv("ANDROID_KEY_ALIAS").orEmpty()
                keyPassword = System.getenv("ANDROID_KEY_PASSWORD").orEmpty()
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro",
            )
            signingConfig = if (hasReleaseSigning) {
                signingConfigs.getByName("release")
            } else {
                signingConfigs.getByName("debug")
            }
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
}

dependencies {
    implementation(fileTree(mapOf("dir" to "libs", "include" to listOf("*.aar"))))

    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("androidx.activity:activity-ktx:1.9.3")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.webkit:webkit:1.12.1")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.9.0")
}
