package com.sesame.app.data.profile

import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

/**
 * The Gradle exporter is a caller of the unified verifier: a valid profile is
 * exported and an invalid one fails validation before any output is staged.
 */
class ProfileExporterVerifierTest {
    private fun profileText(vendorFile: String): String = """
        schema_version = 4
        release = "5.4.233-qgki-gbb70cde46897"
        devices = null
        kernel {
          image_base = null
          symbols = null
          struct = null
          heap = null
          dirtyfrag = "unknown"
          kdp = false
        }
        ghostlock {
          syscall = null
          carrier = null
          anchor = null
          syscalls = null
          module {
            asset = "modules/5.4.233-qgki-gbb70cde46897.ko"
            sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            crcs { module_layout = "0x4e974a74" }
            vendor_files = ["$vendorFile"]
          }
          execution = null
        }
        timer = null
    """.trimIndent()

    private fun runExporter(profile: String): File {
        val buildRoot = Path.of(System.getProperty("java.io.tmpdir"), "build")
        Files.createDirectories(buildRoot)
        val base = Files.createTempDirectory(buildRoot, "profile-export-test").toFile()
        val src = File(base, "profiles").apply { mkdirs() }
        val assets = generateSequence(File(System.getProperty("user.dir"))) { it.parentFile }
            .map { File(it, "app/src/main/assets/kernel_profiles") }
            .firstOrNull { it.isDirectory }
            ?: error("bundled profile assets not found")
        assets.listFiles { file ->
            file.isFile && (file.name == "execution-tuning.conf" ||
                (file.name.startsWith("execution-") && file.name.endsWith(".conf")))
        }.orEmpty().forEach { File(src, it.name).writeText(it.readText()) }
        File(src, "index.conf").writeText(
            """
            profiles = [
              { release = "5.4.233-qgki-gbb70cde46897", file = "5.4.233.conf" }
            ]
            """.trimIndent(),
        )
        File(src, "5.4.233.conf").writeText(profile)
        val out = File(base, "out").apply { mkdirs() }
        ProfileExporter.main(arrayOf(src.absolutePath, out.absolutePath, out.absolutePath))
        return out
    }

    @Test
    fun `a valid profile is exported through the unified verifier`() {
        val out = runExporter(profileText("/vendor/lib64/libexample.so"))
        assertTrue(out.isDirectory)
    }

    @Test
    fun `an invalid profile fails validation before output is staged`() {
        val error = assertThrows(IllegalStateException::class.java) {
            runExporter(profileText("relative.so"))
        }
        assertTrue(
            error.message.orEmpty(),
            error.message.orEmpty().contains("ghostlock.module.vendor_files"),
        )
    }
}
