import java.util.Properties

plugins {
    id("com.android.application") version "9.1.0" apply false
    id("org.jetbrains.kotlin.plugin.compose") version "2.4.20" apply false
    id("org.jetbrains.kotlin.jvm") version "2.4.20" apply false
}

private fun localProperties(): Properties = Properties().also { properties ->
    val propertiesFile = rootProject.file("local.properties")
    if (propertiesFile.isFile) {
        propertiesFile.inputStream().use(properties::load)
    }
}

private fun ondkHome(): String? =
    System.getenv("ONDK_HOME")?.takeIf(String::isNotBlank)
        ?: localProperties().getProperty("ondk.dir")?.takeIf(String::isNotBlank)

private fun useOndk(): Boolean = !ondkHome().isNullOrBlank()

private fun resolveNdkDir(): String {
    val ondk = ondkHome()
    if (ondk != null) return ondk

    val properties = localProperties()
    val ndkEnvironment = System.getenv("ANDROID_NDK_HOME")
        ?: System.getenv("ANDROID_NDK_ROOT")
    if (!ndkEnvironment.isNullOrBlank()) return ndkEnvironment

    properties.getProperty("ndk.dir")?.takeIf(String::isNotBlank)?.let { return it }

    val sdkDir = properties.getProperty("sdk.dir") ?: System.getenv("ANDROID_HOME")
    if (!sdkDir.isNullOrBlank()) {
        val ndkRoot = File(sdkDir, "ndk")
        val versions = ndkRoot.listFiles()
            ?.filter(File::isDirectory)
            ?.map(File::getName)
            ?.sorted()
            .orEmpty()
        if (versions.isNotEmpty()) return File(ndkRoot, versions.last()).absolutePath
    }

    throw GradleException("NDK not found; set ANDROID_NDK_HOME or ndk.dir in local.properties")
}

private data class NdkTools(val clang: String, val ar: String)

private fun resolveCargoExecutable(): String {
    val cargoOnPath = System.getenv("PATH")
        .orEmpty()
        .split(File.pathSeparator)
        .asSequence()
        .map { File(it, "cargo") }
        .firstOrNull { it.isFile && it.canExecute() }
    if (cargoOnPath != null) return cargoOnPath.absolutePath

    val cargoInRustupHome = File(System.getProperty("user.home"), ".cargo/bin/cargo")
    return if (cargoInRustupHome.isFile && cargoInRustupHome.canExecute()) {
        cargoInRustupHome.absolutePath
    } else {
        "cargo"
    }
}

private fun extractNdkTools(): NdkTools {
    val ndk = resolveNdkDir()
    val osName = System.getProperty("os.name").lowercase()
    val isWindows = osName.contains("windows")
    val prebuilt = when {
        isWindows -> "windows-x86_64"
        osName.contains("mac") -> "darwin-x86_64"
        else -> "linux-x86_64"
    }
    val binDir = File(ndk, "toolchains/llvm/prebuilt/$prebuilt/bin")
    return NdkTools(
        clang = File(
            binDir,
            if (isWindows) "aarch64-linux-android34-clang.cmd" else "aarch64-linux-android34-clang",
        ).absolutePath,
        ar = File(binDir, if (isWindows) "llvm-ar.exe" else "llvm-ar").absolutePath,
    )
}

// Every module's output lives under the root build/ directory (native,
// host-test, extract, kernel-profiles, app). Delete the whole tree here so a
// single root `clean` resets all of them.
tasks.register<Delete>("clean") {
    description = "Delete the root build/ directory (all module outputs)."
    delete(layout.buildDirectory)
}

tasks.register<Exec>("buildGhostlockNative") {
    description = "buildGhostlockNative"
    workingDir(file("src"))
    commandLine("make", "ghostlock")
    val ndk = resolveNdkDir()
    environment("ANDROID_NDK_HOME", ndk)
    environment("NDK_ROOT", ndk)
    inputs.files(
        fileTree("src") { include("**/*.c", "**/*.h", "**/*.cpp", "**/*.hpp") },
        /* Embedded as a C string into the binary by the Makefile. */
        fileTree("src/core/handoff") { include("*.sh", "vendor/*.sh") },
        file("src/Makefile"),
    )
    outputs.file(file("build/native/ghostlock"))
}

/* The AArch32 compat carrier helper. It is a static armv7 executable, not a
 * shared library; packaging it under lib/arm64-v8a/ lets the 64-bit native
 * exec it from nativeLibraryDir, the same directory as libghostlock.so, with
 * the app's SELinux domain and seccomp filter (docs/analysis/
 * compat-select-carrier-plan.md). */
tasks.register<Exec>("buildGhostlockCompatHelper") {
    description = "buildGhostlockCompatHelper"
    workingDir(file("src"))
    commandLine("make", "compat-helper")
    val ndk = resolveNdkDir()
    environment("ANDROID_NDK_HOME", ndk)
    environment("NDK_ROOT", ndk)
    inputs.files(
        fileTree("src") { include("**/*.c", "**/*.h", "**/*.cpp", "**/*.hpp") },
        file("src/Makefile"),
    )
    outputs.file(file("build/native/ghostlock32"))
}

tasks.register<Exec>("buildDirtyfragProbe") {
    description = "buildDirtyfragProbe"
    workingDir(file("src"))
    commandLine("make", "dfprobe")
    val ndk = resolveNdkDir()
    environment("ANDROID_NDK_HOME", ndk)
    environment("NDK_ROOT", ndk)
    inputs.files(
        fileTree("src/core/probe") { include("**/*.c", "**/*.h") },
        file("src/Makefile"),
    )
    outputs.file(file("build/native/libdfprobe.so"))
}

/* The timer route tool (CVE-2026-98260): a standalone static aarch64
 * executable delivered over Shizuku and exec'd from nativeLibraryDir. It is
 * never loaded as a library (docs/analysis/timer-w3-app-delivery-plan.md). */
tasks.register<Exec>("buildTimerTool") {
    description = "buildTimerTool"
    workingDir(file("src"))
    commandLine("make", "timer")
    val ndk = resolveNdkDir()
    environment("ANDROID_NDK_HOME", ndk)
    environment("NDK_ROOT", ndk)
    inputs.files(
        fileTree("src/timer") { include("**/*.c", "**/*.h") },
        /* The same embedded core as the native: a core change must rebuild
         * this tool too, or the packaged libtimer.so carries the old script. */
        fileTree("src/core/handoff") { include("*.sh", "vendor/*.sh") },
        file("src/Makefile"),
    )
    outputs.file(file("build/native/timer"))
}

/* Tiny freestanding static selinuxfs probe (P4): packaged beside
 * libghostlock.so and exec'd by the root handoff script. */
tasks.register<Exec>("buildSelprobe") {
    description = "buildSelprobe"
    workingDir(file("src"))
    commandLine("make", "selprobe")
    val ndk = resolveNdkDir()
    environment("ANDROID_NDK_HOME", ndk)
    environment("NDK_ROOT", ndk)
    inputs.files(
        file("src/core/handoff/selprobe.c"),
        file("src/Makefile"),
    )
    outputs.file(file("build/native/selprobe"))
}

tasks.register<Copy>("prepareGhostlockJniLibs") {
    description = "prepareGhostlockJniLibs"
    dependsOn("buildGhostlockNative")
    dependsOn("buildGhostlockCompatHelper")
    dependsOn("buildDirtyfragProbe")
    dependsOn("buildTimerTool")
    dependsOn("buildSelprobe")
    from("build/native/ghostlock") { rename { "libghostlock.so" } }
    from("build/native/ghostlock32") { rename { "libghostlock32.so" } }
    from("build/native/libdfprobe.so") { rename { "libdfprobe.so" } }
    from("build/native/timer") { rename { "libtimer.so" } }
    from("build/native/selprobe") { rename { "libselprobe.so" } }
    into("app/src/main/jniLibs/arm64-v8a")
    /* Strip only the packaged copies: static libc++ carries its DWARF into the
     * binary, while the top-level ghostlock keeps its symbols for the
     * disassembly comparisons. Paths are captured as plain strings so the
     * configuration cache can serialize this task. */
    val stripPath = File(extractNdkTools().clang)
        .resolveSibling("llvm-strip").absolutePath
    val packagedDir = File(rootDir, "app/src/main/jniLibs/arm64-v8a")
    doLast {
        for (name in listOf("libghostlock.so", "libghostlock32.so", "libdfprobe.so", "libtimer.so", "libselprobe.so")) {
            val code = ProcessBuilder(stripPath, "--strip-all", File(packagedDir, name).absolutePath)
                .inheritIO()
                .start()
                .waitFor()
            check(code == 0) { "llvm-strip $name failed with $code" }
        }
    }
}

tasks.register<Exec>("buildGhostlockExtract") {
    description = "buildGhostlockExtract"
    val tools = extractNdkTools()
    val isOndk = useOndk()
    val command = mutableListOf(resolveCargoExecutable())
    if (isOndk) command += "+ondk"
    /* The OTA URL path uses the extractor's own payload extraction (same code
     * as local payload.bin / OTA ZIP inputs), so the Android build carries the
     * http feature (payload-extract/http-rustls). */
    command += listOf("build", "--release", "--target", "aarch64-linux-android", "--features", "http")
    if (isOndk) {
        command += listOf("-Z", "build-std=std,panic_abort")
        command += listOf("-Z", "build-std-features=optimize_for_size")
    }
    workingDir(rootProject.file("tools/extract_rs"))
    commandLine(command)
    environment("CC_aarch64_linux_android", tools.clang)
    environment("AR_aarch64_linux_android", tools.ar)
    environment("CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER", tools.clang)
    environment("RUSTFLAGS", "-C force-unwind-tables=no -C link-arg=-Wl,--icf=all")
    if (isOndk) environment("RUSTC_BOOTSTRAP", "1")
    inputs.files(
        fileTree("tools/extract_rs/src") { include("**/*.rs") },
        file("tools/extract_rs/Cargo.toml"),
        file("tools/extract_rs/Cargo.lock"),
    )
    inputs.property("useOndk", isOndk)
    outputs.file(file("build/extract/aarch64-linux-android/release/ghostlock-extract"))
}

tasks.register<Exec>("buildGhostlockExtractHost") {
    description = "Build the host ghostlock-extract binary (the unified profile verifier)"
    val command = mutableListOf(resolveCargoExecutable())
    command += listOf("build", "--release")
    workingDir(rootProject.file("tools/extract_rs"))
    commandLine(command)
    inputs.files(
        fileTree("tools/extract_rs/src") { include("**/*.rs") },
        file("tools/extract_rs/Cargo.toml"),
        file("tools/extract_rs/Cargo.lock"),
    )
    outputs.file(layout.buildDirectory.file("extract/release/ghostlock-extract"))
}

tasks.register<Copy>("prepareGhostlockExtractJniLibs") {
    description = "prepareGhostlockExtractJniLibs"
    dependsOn("buildGhostlockExtract")
    from("build/extract/aarch64-linux-android/release/ghostlock-extract")
    into("app/src/main/jniLibs/arm64-v8a")
    rename { "libextract.so" }
}
