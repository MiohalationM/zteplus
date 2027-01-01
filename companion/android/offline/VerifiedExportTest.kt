package io.zteplus.companion

import java.io.ByteArrayOutputStream
import java.io.IOException

// Compile together with VerifiedExport.kt and ExternalBackupHelper.kt using kotlinc on a JDK workstation.
fun main() {
    val bytes = ByteArray(100_003) { (it % 127).toByte() }
    fun attempt(
        expected: Long = bytes.size.toLong(),
        actual: ByteArray? = bytes,
        cancel: Boolean = false,
    ): Boolean {
        val sink = ByteArrayOutputStream()
        return try {
            exportVerified(expected, bytes.inputStream(), { sink }, { actual?.inputStream() }) {
                if (cancel && sink.size() > 0) throw IOException("Interrupted")
            }
            check(sink.toByteArray().contentEquals(bytes))
            true
        } catch (_: IOException) {
            false
        }
    }

    check(attempt())
    check(!attempt(expected = 0))
    check(!attempt(expected = bytes.size - 1L))
    check(!attempt(expected = bytes.size + 1L))
    check(!attempt(actual = null))
    check(!attempt(actual = bytes.copyOf(15)))
    check(!attempt(actual = bytes.clone().apply { set(7, 42) }))
    check(!attempt(cancel = true))

    // MIME resolution for Android 11+ SAF ACTION_CREATE_DOCUMENT.
    check(resolveExportMimeType("zteplus-migration-20270102-030000.zip") == "application/zip")
    check(resolveExportMimeType("backup.ZIP") == "application/zip")
    check(resolveExportMimeType("unknown", "application/zip") == "application/zip")
    check(resolveExportMimeType("zteplus-diagnostics.md") == "text/markdown")
    check(resolveExportMimeType("zteplus_ed25519") == "application/octet-stream")
    check(resolveExportMimeType("config.bin") == "application/octet-stream")

    // Strict loopback export path allowlist for JS bridge.
    check(isAllowedExportRelativePath("/api/migration/export"))
    check(isAllowedExportRelativePath("/api/migration/export?active_key_file=key1"))
    check(isAllowedExportRelativePath("/api/backups/download?path=20270102&format=zip"))
    check(isAllowedExportRelativePath("/api/keys/download?source=keys&name=zteplus_ed25519"))
    check(isAllowedExportRelativePath("/api/diagnostics?download=1"))
    check(!isAllowedExportRelativePath("https://evil.example/api/migration/export"))
    check(!isAllowedExportRelativePath("//evil.example/api/migration/export"))
    check(!isAllowedExportRelativePath("/api/migration/export/../profile"))
    check(!isAllowedExportRelativePath("/api/profile"))
    check(!isAllowedExportRelativePath("/api/connect"))
    check(!isAllowedExportRelativePath(""))

    // External folder label formatting.
    check(formatExternalTreeLabel("primary:Download/ZTEPlus") == "内部存储 / Download/ZTEPlus")
    check(formatExternalTreeLabel("primary:") == "内部存储根目录")
    check(formatExternalTreeLabel("1234-5678:Backups/Router") == "外置存储 (1234-5678) / Backups/Router")
    check(formatExternalTreeLabel("", "ZTEPlus") == "ZTEPlus")

    // Suggested filenames when called directly via JS bridge.
    check(suggestExportFilenameFromPath("/api/migration/export?active_key_file=", "20270102-030000") == "zteplus-migration-20270102-030000.zip")
    check(suggestExportFilenameFromPath("/api/backups/download?path=20270102-be5100&format=zip", "20270102-030000") == "20270102-be5100.zip")
    check(suggestExportFilenameFromPath("/api/backups/download?path=20270102-be5100", "20270102-030000") == "20270102-be5100-config.bin")
    check(suggestExportFilenameFromPath("/api/keys/download?source=keys&name=zteplus_ed25519", "20270102-030000") == "zteplus_ed25519")
    check(suggestExportFilenameFromPath("/api/diagnostics?download=1", "20270102-030000") == "zteplus-diagnostics-20270102-030000.md")
}
