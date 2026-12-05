rootProject.name = "bench-kotlin"

// The Java and Kotlin bindings of the repository, built from source (JNI library with Zig, this CPU).
includeBuild("../../bindings/java")

dependencyResolutionManagement {
    repositories {
        mavenCentral()
    }
}
