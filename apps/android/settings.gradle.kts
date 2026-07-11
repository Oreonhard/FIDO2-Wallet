pluginManagement {
  repositories {
    google()
    mavenCentral()
    gradlePluginPortal()
  }
}

dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
  repositories {
    google()
    mavenCentral()
  }
}

rootProject.name = "prf-wallet-android"
include(":apps")
project(":apps").projectDir = file("container")
include(":apps:android")
project(":apps:android").projectDir = file("module")
