package io.zteplus.companion

import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.security.MessageDigest

// Keep the source, readback and destination independent. A successful write
// is insufficient: document providers may close after a short write.
internal fun exportVerified(
    expected: Long,
    source: InputStream,
    destination: () -> OutputStream?,
    readBack: () -> InputStream?,
    checkActive: () -> Unit,
) {
    if (expected <= 0) throw IOException("Missing length")
    val buffer = ByteArray(32 * 1024)

    fun digest(input: InputStream, output: OutputStream?): ByteArray {
        var count = 0L
        val hash = MessageDigest.getInstance("SHA-256")
        while (true) {
            checkActive()
            val n = input.read(buffer)
            if (n < 0) break
            if (n == 0 || n > expected - count) throw IOException("Length mismatch")
            output?.write(buffer, 0, n)
            hash.update(buffer, 0, n)
            count += n
        }
        if (count != expected) throw IOException("Incomplete file")
        return hash.digest()
    }

    checkActive()
    val written = (destination() ?: throw IOException("No output")).use { digest(source, it) }
    checkActive()
    val saved = (readBack() ?: throw IOException("No readback")).use { digest(it, null) }
    if (!MessageDigest.isEqual(written, saved)) throw IOException("Readback mismatch")
}
