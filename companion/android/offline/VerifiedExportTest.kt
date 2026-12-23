package io.zteplus.companion

import java.io.ByteArrayOutputStream
import java.io.IOException

// Compile together with VerifiedExport.kt using kotlinc on a JDK workstation.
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
}
