plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
    id("org.jetbrains.kotlin.plugin.serialization")
    id("com.google.devtools.ksp")
}

val dynamicVersionCode = (project.findProperty("versionCode") as String?)?.toIntOrNull()
    ?: System.getenv("NEXUS_VERSION_CODE")?.toIntOrNull()
    ?: 28
val dynamicVersionName = (project.findProperty("versionName") as String?)
    ?: System.getenv("NEXUS_VERSION_NAME")
    ?: "28.0.0"

android {
    namespace = "com.xrljosedv.nexusscope"
    compileSdk = 34

    defaultConfig {
        applicationId = "com.xrljosedv.nexusscope"
        minSdk = 26
        targetSdk = 34
        versionCode = dynamicVersionCode
        versionName = dynamicVersionName
    }

    signingConfigs {
        val fixedKeystore = file("nexusscope-fixed.jks")
        val ksPass = System.getenv("NEXUS_KEYSTORE_PASS") ?: "nexusscope2026"
        val kAlias = System.getenv("NEXUS_KEY_ALIAS") ?: "nexusscope"
        val kPass = System.getenv("NEXUS_KEY_PASS") ?: "nexusscope2026"
        getByName("debug") {
            if (fixedKeystore.exists()) {
                storeFile = fixedKeystore
                storePassword = ksPass
                keyAlias = kAlias
                keyPassword = kPass
            }
        }
        create("fixedRelease") {
            if (fixedKeystore.exists()) {
                storeFile = fixedKeystore
                storePassword = ksPass
                keyAlias = kAlias
                keyPassword = kPass
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            signingConfig = if (file("nexusscope-fixed.jks").exists()) {
                signingConfigs.getByName("fixedRelease")
            } else {
                signingConfigs.getByName("debug")
            }
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
        }
        debug {
            isDebuggable = true
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    buildFeatures {
        compose = true
    }

    packaging {
        resources {
            excludes += setOf(
                "META-INF/versions/9/OSGI-INF/MANIFEST.MF",
                "META-INF/DEPENDENCIES",
                "META-INF/LICENSE*",
                "META-INF/NOTICE*",
                "META-INF/INDEX.LIST"
            )
        }
    }
}

dependencies {
    implementation("androidx.core:core-ktx:1.13.1")
    implementation("androidx.appcompat:appcompat:1.7.0")
    implementation("com.google.android.material:material:1.12.0")
    implementation("androidx.recyclerview:recyclerview:1.3.2")
    implementation("androidx.constraintlayout:constraintlayout:2.1.4")
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-android:1.8.1")
    implementation("org.jetbrains.kotlinx:kotlinx-serialization-json:1.7.1")

    val composeBom = platform("androidx.compose:compose-bom:2024.06.00")
    implementation(composeBom)
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.material:material-icons-extended")
    implementation("androidx.activity:activity-compose:1.9.1")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.4")
    implementation("androidx.lifecycle:lifecycle-viewmodel-compose:2.8.4")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.4")

    implementation("androidx.room:room-runtime:2.6.1")
    implementation("androidx.room:room-ktx:2.6.1")
    ksp("androidx.room:room-compiler:2.6.1")

    implementation("com.squareup.okhttp3:okhttp:4.12.0")
    implementation("com.squareup.okhttp3:okhttp-brotli:4.12.0")
    implementation("com.squareup.okhttp3:okhttp-tls:4.12.0")
    implementation("com.squareup.okio:okio:3.9.0")
    implementation("org.brotli:dec:0.1.2")
    implementation("com.google.code.gson:gson:2.11.0")
    implementation("org.jsoup:jsoup:1.18.1")
    implementation("commons-codec:commons-codec:1.17.1")
    implementation("org.bouncycastle:bcprov-jdk15to18:1.78.1")
    implementation("org.bouncycastle:bcpkix-jdk15to18:1.78.1")
    implementation("com.android.tools.smali:smali-dexlib2:3.0.9")
    implementation("com.android.tools.build:apksig:8.7.2")
    implementation("com.google.guava:listenablefuture:9999.0-empty-to-avoid-conflict-with-guava")
}
