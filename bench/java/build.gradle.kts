plugins {
    application
}

// Outputs under bench/build, with the other harnesses.
layout.buildDirectory = file("../build/java")


tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

dependencies {
    implementation("io.github.deltartificial.falcon:falcon:0.0.1")
}

application {
    mainClass = "falconbench.Main"
    applicationName = "bench-java"
}
