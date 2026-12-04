// Compile-only signatures of the @SystemApi classes the system flavor uses
// (android.jar in the SDK has only the public API). Never packaged: the
// device's framework has the real ones.
plugins {
    `java-library`
}

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

val sdk = System.getenv("ANDROID_HOME")
    ?: System.getenv("ANDROID_SDK_ROOT")
    ?: rootProject.file("local.properties").takeIf { it.exists() }
        ?.readLines()?.firstOrNull { it.startsWith("sdk.dir=") }?.substringAfter("=")
    ?: error("set ANDROID_HOME or sdk.dir in local.properties")

dependencies {
    compileOnly(files("$sdk/platforms/android-35/android.jar"))
}
