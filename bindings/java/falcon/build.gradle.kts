plugins {
    `java-library`
    `maven-publish`
}

tasks.withType<JavaCompile>().configureEach {
    options.release = 17
    options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
}

publishing {
    publications.create<MavenPublication>("maven") {
        from(components["java"])
    }
}

dependencies {
    testImplementation(platform("org.junit:junit-bom:6.1.3"))
    testImplementation("org.junit.jupiter:junit-jupiter")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

// The static library of the repository, built by Zig, linked with the JNI shim into
// falcon/native/<os>-<arch>/ in the jar's resources.
val repository = rootDir.resolve("../..")
val zig = providers.environmentVariable("ZIG").orElse("zig")
val zigCpu = providers.gradleProperty("zigCpu").orElse("native")
val zigPrefix = layout.buildDirectory.dir("zig")
val nativeResources = layout.buildDirectory.dir("native")
val osName = System.getProperty("os.name").lowercase()
val system = if (osName.startsWith("mac")) "macos" else if (osName.startsWith("windows")) "windows" else "linux"
val arch = System.getProperty("os.arch").let {
    when (it) {
        "amd64", "x86_64" -> "x86_64"
        "arm64", "aarch64" -> "aarch64"
        else -> it
    }
}
val platform = "$system-$arch"
val javaHome = File(System.getProperty("java.home"))

val zigBuild = tasks.register<Exec>("zigBuild") {
    inputs.dir(repository.resolve("src"))
    inputs.file(repository.resolve("build.zig"))
    outputs.dir(zigPrefix)
    workingDir = repository
    commandLine(
        zig.get(), "build", "-Doptimize=ReleaseFast", "-Dcpu=${zigCpu.get()}",
        "--prefix", zigPrefix.get().asFile.path,
    )
}

val jni = tasks.register<Exec>("jni") {
    dependsOn(zigBuild)
    val source = file("src/main/c/falcon_jni.c")
    val prefix = zigPrefix.get().asFile
    val library = prefix.resolve(if (system == "windows") "lib/falcon_static.lib" else "lib/libfalcon.a")
    val output = nativeResources.get().asFile
        .resolve("falcon/native/$platform/${System.mapLibraryName("falcon_jni")}")
    val includes = mapOf("macos" to "darwin", "windows" to "win32", "linux" to "linux").getValue(system)
    inputs.file(source)
    inputs.property("zigCpu", zigCpu)
    outputs.dir(nativeResources)
    doFirst { output.parentFile.mkdirs() }
    commandLine(
        listOf(
            zig.get(), "cc", "-shared", "-O2", "-mcpu=${zigCpu.get()}",
            "-I${javaHome.resolve("include")}", "-I${javaHome.resolve("include/$includes")}",
            "-I${prefix.resolve("include")}", source.path, library.path, "-o", output.path,
        ) + if (system == "linux") listOf("-lpthread", "-lm") else emptyList(),
    )
}

sourceSets.main {
    resources.srcDir(files(nativeResources).builtBy(jni))
}

tasks.test {
    useJUnitPlatform()
    systemProperty("falcon.vectors", repository.resolve("vectors").path)
    testLogging {
        events("failed")
        exceptionFormat = org.gradle.api.tasks.testing.logging.TestExceptionFormat.FULL
    }
}

// Sign and verify, as bindings/bench.c times them: gradle :falcon:bench
tasks.register<JavaExec>("bench") {
    classpath = sourceSets.test.get().runtimeClasspath
    mainClass = "falcon.Bench"
}
