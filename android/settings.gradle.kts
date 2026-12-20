pluginManagement {
    repositories {
        // Public Maven group mirror (Google Maven + Maven Central). Kept first because
        // dl.google.com is unreachable from some networks; standard repositories remain
        // as fallbacks.
        maven { url = uri("https://mirrors.cloud.tencent.com/nexus/repository/maven-public/") }
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        maven { url = uri("https://mirrors.cloud.tencent.com/nexus/repository/maven-public/") }
        google()
        mavenCentral()
    }
}

rootProject.name = "SayaClient"
include(":app")
