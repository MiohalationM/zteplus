package io.zteplus.companion

import java.net.URLDecoder
import java.util.Locale

private val ALLOWED_EXPORT_API_PATHS = setOf(
    "/api/migration/export",
    "/api/backups/download",
    "/api/keys/download",
    "/api/diagnostics",
)

internal fun resolveExportMimeType(filename: String, serverMime: String? = null): String {
    val cleanName = filename.trim().lowercase(Locale.ROOT)
    val cleanMime = serverMime?.substringBefore(';')?.trim()?.lowercase(Locale.ROOT).orEmpty()
    return when {
        cleanName.endsWith(".zip") || cleanMime == "application/zip" -> "application/zip"
        cleanName.endsWith(".md") || cleanMime == "text/markdown" -> "text/markdown"
        else -> "application/octet-stream"
    }
}

internal fun isAllowedExportRelativePath(rawPath: String?): Boolean {
    val s = rawPath?.trim().orEmpty()
    if (!s.startsWith("/") || s.startsWith("//")) return false
    if (s.contains('\\') || s.contains('\r') || s.contains('\n') || s.contains('\u0000')) return false
    val pathOnly = s.substringBefore('?').substringBefore('#')
    if (pathOnly.contains("..")) return false
    return pathOnly in ALLOWED_EXPORT_API_PATHS
}

internal fun sanitizeExportFilename(name: String, fallback: String = "config.bin"): String {
    val cleaned = name
        .substringAfterLast('/')
        .substringAfterLast('\\')
        .replace("\u0000", "")
        .replace("\r", "")
        .replace("\n", "")
        .trim()
        .trimStart('.')
    return cleaned.ifEmpty { fallback }
}

internal fun formatExternalTreeLabel(treeDocId: String?, fallbackSegment: String? = null): String {
    val raw = treeDocId?.trim().orEmpty()
    if (raw.isEmpty()) {
        val fb = fallbackSegment?.trim().orEmpty()
        return if (fb.isNotEmpty()) fb else "已选外置目录"
    }
    val colonIdx = raw.indexOf(':')
    if (colonIdx >= 0) {
        val volume = raw.substring(0, colonIdx).trim()
        val relPath = raw.substring(colonIdx + 1).trim().trimStart('/')
        return when {
            volume.equals("primary", ignoreCase = true) -> {
                if (relPath.isEmpty()) "内部存储根目录" else "内部存储 / $relPath"
            }
            volume.equals("home", ignoreCase = true) -> {
                if (relPath.isEmpty()) "Documents" else "Documents / $relPath"
            }
            volume.isNotEmpty() -> {
                if (relPath.isEmpty()) "外置存储 ($volume)" else "外置存储 ($volume) / $relPath"
            }
            relPath.isNotEmpty() -> relPath
            else -> "已选外置目录"
        }
    }
    return raw
}

internal fun suggestExportFilenameFromPath(rawPath: String, utcCompactStamp: String): String {
    val clean = rawPath.trim()
    val pathOnly = clean.substringBefore('?').substringBefore('#')
    val query = clean.substringAfter('?', "").substringBefore('#')
    val params = parseQueryParams(query)

    return when (pathOnly) {
        "/api/migration/export" -> "zteplus-migration-$utcCompactStamp.zip"
        "/api/diagnostics" -> "zteplus-diagnostics-$utcCompactStamp.md"
        "/api/keys/download" -> {
            val name = params["name"].orEmpty()
            sanitizeExportFilename(name, "zteplus_ed25519")
        }
        "/api/backups/download" -> {
            val rel = params["path"].orEmpty().replace('\\', '/').trim('/')
            val format = params["format"].orEmpty().trim()
            if (format.equals("zip", ignoreCase = true)) {
                val base = sanitizeExportFilename(rel.replace('/', '-'), "zteplus-backup")
                if (base.endsWith(".zip", ignoreCase = true)) base else "$base.zip"
            } else if (rel.isNotEmpty()) {
                val flat = sanitizeExportFilename(rel.replace('/', '-'), "config.bin")
                when {
                    flat.endsWith(".bin", ignoreCase = true) -> flat
                    !flat.contains('.') -> "$flat-config.bin"
                    else -> flat
                }
            } else {
                "config.bin"
            }
        }
        else -> "config.bin"
    }
}

private fun parseQueryParams(query: String): Map<String, String> {
    if (query.isEmpty()) return emptyMap()
    val out = LinkedHashMap<String, String>()
    for (pair in query.split('&')) {
        if (pair.isEmpty()) continue
        val eq = pair.indexOf('=')
        val rawKey = if (eq >= 0) pair.substring(0, eq) else pair
        val rawVal = if (eq >= 0) pair.substring(eq + 1) else ""
        val key = runCatching { URLDecoder.decode(rawKey, "UTF-8") }.getOrDefault(rawKey)
        val value = runCatching { URLDecoder.decode(rawVal, "UTF-8") }.getOrDefault(rawVal)
        if (key.isNotEmpty()) {
            out[key] = value
        }
    }
    return out
}
