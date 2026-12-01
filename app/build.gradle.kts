import java.util.Properties

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.plugin.compose")
}

android {
    namespace = "com.amurcanov.tgwsproxy"
    compileSdk = 35

    defaultConfig {
        // Свой идентификатор форка (с 1.6.0). Пакеты Kotlin и имена JNI
        // остаются com.amurcanov.tgwsproxy (namespace) — от applicationId они
        // не зависят.
        applicationId = "io.github.koted0.tgwsproxy"
        targetSdk = 35
        versionCode = 162
        versionName = "1.6.2"

        // Откуда приложение проверяет обновления и куда ведут ссылки
        // "Репозиторий"/"Issues" в разделе "Информация".
        buildConfigField("String", "GITHUB_REPO", "\"koted0/tg-ws-proxy-android\"")
        // Версия Flowseal/tg-ws-proxy, с которой синхронизировано Rust-ядро.
        buildConfigField("String", "UPSTREAM_VERSION", "\"1.12.0\"")

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        vectorDrawables {
            useSupportLibrary = true
        }
    }

    flavorDimensions.add("arch")
    productFlavors {
        create("arm32") {
            dimension = "arch"
            minSdk = 21
            ndk {
                abiFilters.clear()
                abiFilters.add("armeabi-v7a")
            }
        }
        create("arm64") {
            dimension = "arch"
            minSdk = 24
            ndk {
                abiFilters.clear()
                abiFilters.add("arm64-v8a")
            }
        }
        create("universal") {
            dimension = "arch"
            minSdk = 21
            ndk {
                abiFilters.clear()
                abiFilters.addAll(listOf("arm64-v8a", "armeabi-v7a"))
            }
        }
    }

    val localProperties = Properties()
    val localPropertiesFile = rootProject.file("local.properties")
    if (localPropertiesFile.exists()) {
        localProperties.load(localPropertiesFile.inputStream())
    }

    // Подпись релиза: переменные окружения (CI) или local.properties (локально).
    // KEYSTORE_FILE — путь к keystore (относительный — от корня проекта),
    // KEYSTORE_PASSWORD, KEY_ALIAS, KEY_PASSWORD.
    fun signingProp(name: String): String? =
        System.getenv(name)?.takeIf { it.isNotBlank() } ?: localProperties.getProperty(name)
    val releaseKeystore = signingProp("KEYSTORE_FILE")
        ?.let { path -> rootProject.file(path.removePrefix("../")) }
        ?.takeIf { it.exists() }

    signingConfigs {
        create("release") {
            if (releaseKeystore != null) {
                storeFile = releaseKeystore
                storePassword = signingProp("KEYSTORE_PASSWORD")
                keyAlias = signingProp("KEY_ALIAS")
                keyPassword = signingProp("KEY_PASSWORD") ?: signingProp("KEYSTORE_PASSWORD")
            }
            enableV1Signing = true
            enableV2Signing = true
            enableV3Signing = true
        }
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            isShrinkResources = true
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            if (releaseKeystore != null) {
                signingConfig = signingConfigs.getByName("release")
                println("Release signing: ${releaseKeystore.absolutePath}")
            } else {
                // Без keystore — debug-ключ (неподписанный APK Android не
                // поставит). Такие сборки не обновляются поверх релизов и
                // в релизы CI не попадают: там подпись сверяется с
                // signing/release-cert.sha256.
                signingConfig = signingConfigs.getByName("debug")
                println("WARNING: release keystore not found, using debug signing")
            }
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
    // composeOptions removed — AGP 9.x handles Compose compiler internally
    packaging {
        resources {
            excludes += "/META-INF/{AL2.0,LGPL2.1}"
        }
    }
    // Нативные библиотеки лежат в стандартном src/main/jniLibs (build_so.sh / CI).
}

dependencies {
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("androidx.lifecycle:lifecycle-runtime-ktx:2.8.7")
    implementation("androidx.lifecycle:lifecycle-runtime-compose:2.8.7")
    implementation("androidx.activity:activity-compose:1.9.3")
    implementation(platform("androidx.compose:compose-bom:2024.12.01"))
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.ui:ui-tooling-preview")
    implementation("androidx.compose.material3:material3")

    // DataStore for persistent settings
    implementation("androidx.datastore:datastore-preferences:1.1.1")

    debugImplementation("com.squareup.leakcanary:leakcanary-android:2.14")
    implementation("androidx.compose.material:material-icons-extended")
}
