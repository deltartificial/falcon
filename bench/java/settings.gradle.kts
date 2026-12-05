rootProject.name = "bench-java"

// The Java binding of the repository, built from source (its JNI library with Zig, this CPU).
includeBuild("../../bindings/java")

dependencyResolutionManagement {
    repositories {
        mavenCentral()
    }
}
