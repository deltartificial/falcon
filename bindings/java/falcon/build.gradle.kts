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
// falcon/native/<os>-<arch>/ in the jar's resources: for this machine (CPU: zigCpu, default
// native), or for each platform of -PfalconPlatforms=linux-x86_64,macos-aarch64,... (baseline CPU,
// cross-compiled by Zig, macOS 11.0 and glibc 2.17). FALCON_ZIG: the zig binary;
// FALCON_ZIG_JOBS: passed to zig as -j<N>.
val repository = rootDir.resolve("../..")
val zig = providers.environmentVariable("FALCON_ZIG").orElse("zig").get()
val zigJobs = providers.environmentVariable("FALCON_ZIG_JOBS").orNull?.takeIf { it.isNotEmpty() }
val zigCpu = providers.gradleProperty("zigCpu").orElse("native").get()
val javaHome = File(System.getProperty("java.home"))
val osName = System.getProperty("os.name").lowercase()
val hostSystem = if (osName.startsWith("mac")) "macos" else if (osName.startsWith("windows")) "windows" else "linux"
val hostArch = System.getProperty("os.arch").let {
    when (it) {
        "amd64", "x86_64" -> "x86_64"
        "arm64", "aarch64" -> "aarch64"
        else -> it
    }
}
val zigTargets = mapOf(
    "linux-x86_64" to "x86_64-linux-gnu.2.17",
    "linux-aarch64" to "aarch64-linux-gnu.2.17",
    "macos-x86_64" to "x86_64-macos.11.0",
    "macos-aarch64" to "aarch64-macos.11.0",
    "windows-x86_64" to "x86_64-windows-gnu",
)
val crossPlatforms = providers.gradleProperty("falconPlatforms").orNull
    ?.split(",")?.map { it.trim() }?.filter { it.isNotEmpty() }
crossPlatforms?.forEach { require(it in zigTargets) { "falconPlatforms: unknown platform $it (${zigTargets.keys})" } }
val nativeResources = layout.buildDirectory.dir("native")

val jniTasks = (crossPlatforms ?: listOf("$hostSystem-$hostArch")).map { platform ->
    val cross = crossPlatforms != null
    val system = platform.substringBefore("-")
    val prefix = layout.buildDirectory.dir(if (cross) "zig/$platform" else "zig").get().asFile
    val target = if (cross) listOf("-Dtarget=${zigTargets.getValue(platform)}") else emptyList()
    val cpu = if (cross) "baseline" else zigCpu
    val jobs = if (zigJobs != null) listOf("-j$zigJobs") else emptyList()
    val taskSuffix = if (cross) platform.split("-").joinToString("") { it.replaceFirstChar(Char::uppercase) } else ""
    val zigBuild = tasks.register<Exec>("zigBuild$taskSuffix") {
        inputs.dir(repository.resolve("src"))
        inputs.file(repository.resolve("build.zig"))
        outputs.dir(prefix)
        workingDir = repository
        commandLine(
            listOf(zig, "build", "-Doptimize=ReleaseFast", "-Dcpu=$cpu", "--prefix", prefix.path) + target + jobs,
        )
    }
    tasks.register<Exec>("jni$taskSuffix") {
        dependsOn(zigBuild)
        val source = file("src/main/c/falcon_jni.c")
        val library = prefix.resolve(if (system == "windows") "lib/falcon_static.lib" else "lib/libfalcon.a")
        val name = mapOf("macos" to "libfalcon_jni.dylib", "windows" to "falcon_jni.dll", "linux" to "libfalcon_jni.so")
            .getValue(system)
        val output = nativeResources.get().asFile.resolve("falcon/native/$platform/$name")
        // jni_md.h: the JDK's for this machine, else the definitions of src/main/c/cross.
        val machineIncludes = if (cross) {
            listOf("-I${file("src/main/c/cross")}")
        } else {
            val folder = mapOf("macos" to "darwin", "windows" to "win32", "linux" to "linux").getValue(system)
            listOf("-I${javaHome.resolve("include/$folder")}")
        }
        val zigTarget = if (cross) listOf("-target", zigTargets.getValue(platform)) else emptyList()
        inputs.file(source)
        inputs.property("cpu", cpu)
        inputs.property("platform", platform)
        outputs.file(output)
        doFirst { output.parentFile.mkdirs() }
        // Only the library: not the import library and debug database of a Windows DLL.
        doLast { output.parentFile.listFiles()?.filter { it != output }?.forEach { it.delete() } }
        commandLine(
            listOf(zig, "cc", "-shared", "-O2", "-s", "-mcpu=$cpu") + zigTarget + machineIncludes + listOf(
                "-I${javaHome.resolve("include")}", "-I${prefix.resolve("include")}",
                source.path, library.path, "-o", output.path,
            ) + if (system == "linux") listOf("-lpthread", "-lm") else emptyList(),
        )
    }
}

sourceSets.main {
    resources.srcDir(files(nativeResources).builtBy(jniTasks))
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
