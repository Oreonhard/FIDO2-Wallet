plugins {
  id("com.android.library")
  id("org.jetbrains.kotlin.android")
}

android {
  namespace = "com.raonsecure.prfwallet"
  compileSdk = 34

  defaultConfig {
    minSdk = 28
  }

  compileOptions {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
  }

  kotlinOptions {
    jvmTarget = "17"
  }

  sourceSets {
    getByName("main").java.srcDir("../src/main/java")
    getByName("test").java.srcDir("../src/test/java")
    getByName("test").resources.srcDir("../src/test/resources")
  }

  testOptions {
    unitTests.all {
      it.testLogging {
        events("passed", "skipped", "failed", "standardOut", "standardError")
        showStandardStreams = true
      }
    }
  }
}

val canonicalCryptoFixture =
  rootProject.projectDir.resolve("../../packages/protocol/fixtures/wallet-crypto-v1.json")
val copiedCryptoFixture =
  rootProject.projectDir.resolve("src/test/resources/wallet-crypto-v1.json")
val verifyCryptoFixtureDrift =
  tasks.register("verifyCryptoFixtureDrift") {
    inputs.files(canonicalCryptoFixture, copiedCryptoFixture)
    doLast {
      check(canonicalCryptoFixture.readBytes().contentEquals(copiedCryptoFixture.readBytes())) {
        "wallet-crypto-v1.json test resource drifted from the protocol fixture"
      }
    }
  }

tasks.withType<Test>().configureEach {
  dependsOn(verifyCryptoFixtureDrift)
}

dependencies {
  implementation("androidx.credentials:credentials:1.6.0")
  implementation("org.json:json:20240303")
  testImplementation("junit:junit:4.13.2")
  testImplementation("org.jetbrains.kotlinx:kotlinx-coroutines-test:1.9.0")
}
