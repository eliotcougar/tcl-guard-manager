plugins {
    id("com.android.application")
}

android {
    namespace = "com.tcl.guard"
    compileSdk = 37

    defaultConfig {
        applicationId = "com.tcl.guard"
        minSdk = 24
        targetSdk = 37
        versionCode = 1
        versionName = "fixture-0.1"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlin {
        compilerOptions {
            jvmTarget.set(org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17)
        }
    }
}
