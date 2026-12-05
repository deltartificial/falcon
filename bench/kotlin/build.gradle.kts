plugins {
    kotlin("jvm") version "2.5.0"
    application
}

// Outputs under bench/build, with the other harnesses.
layout.buildDirectory = file("../build/kotlin")

java {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

kotlin {
    compilerOptions {
        jvmTarget = org.jetbrains.kotlin.gradle.dsl.JvmTarget.JVM_17
        allWarningsAsErrors = true
    }
}

dependencies {
    implementation("io.github.deltartificial.falcon:falcon-kotlin:0.0.1")
}

application {
    mainClass = "falconbench.MainKt"
    applicationName = "bench-kotlin"
}
