import Foundation

/// Sanitizes filenames received from local HTTP download headers so exported
/// backup/diagnostic files can never traverse directories or contain invalid
/// filesystem characters.
public enum FilenameSanitizer {
    public static let defaultFilename = "zteplus-export.bin"
    public static let maxLength = 120

    public static func sanitize(_ raw: String?, fallback: String = defaultFilename) -> String {
        let candidate = (raw ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !candidate.isEmpty else { return fallback }

        // Keep only the trailing path component across both POSIX and Windows separators.
        let normalized = candidate.replacingOccurrences(of: "\\", with: "/")
        let lastComponent = normalized.split(separator: "/").last.map(String.init) ?? ""

        var cleaned = ""
        cleaned.reserveCapacity(min(lastComponent.count, maxLength))
        for scalar in lastComponent.unicodeScalars {
            // Strip ASCII control characters, path/glob/reserved characters, and BIDI controls.
            if scalar.value < 0x20 || scalar.value == 0x7F {
                continue
            }
            if (0x202A...0x202E).contains(scalar.value) || (0x2066...0x2069).contains(scalar.value) {
                continue
            }
            switch scalar {
            case "/", "\\", ":", "*", "?", "\"", "<", ">", "|":
                cleaned.append("_")
            default:
                cleaned.unicodeScalars.append(scalar)
            }
        }

        // Trim whitespace first so leading spaces before dots (" .hidden") are stripped too.
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        // Prevent hidden files or "." / ".." traversal names.
        while cleaned.hasPrefix(".") {
            cleaned.removeFirst()
        }
        cleaned = cleaned.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.isEmpty || cleaned == "." || cleaned == ".." {
            return fallback
        }

        cleaned = truncateUTF8(cleaned, maxBytes: maxLength)
        return cleaned
    }

    private static func truncateUTF8(_ input: String, maxBytes: Int) -> String {
        if input.utf8.count <= maxBytes {
            return input
        }
        let ext = (input as NSString).pathExtension
        if !ext.isEmpty && ext.utf8.count <= 16 {
            let dotExt = ".\(ext)"
            let stemBudget = max(1, maxBytes - dotExt.utf8.count)
            let stem = (input as NSString).deletingPathExtension
            let clippedStem = prefixUTF8(stem, maxBytes: stemBudget)
            if !clippedStem.isEmpty {
                return clippedStem + dotExt
            }
        }
        let clipped = prefixUTF8(input, maxBytes: maxBytes)
        return clipped.isEmpty ? defaultFilename : clipped
    }

    private static func prefixUTF8(_ input: String, maxBytes: Int) -> String {
        var result = ""
        var bytes = 0
        for ch in input {
            let chBytes = ch.utf8.count
            if bytes + chBytes > maxBytes {
                break
            }
            result.append(ch)
            bytes += chBytes
        }
        return result.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Extracts filename from a Content-Disposition header (`filename*=` or `filename=`).
    public static func filename(fromContentDisposition header: String?) -> String? {
        guard let header, !header.isEmpty else { return nil }
        let parts = header.split(separator: ";").map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }

        // Prefer RFC 5987 filename*=UTF-8''...
        for part in parts {
            if part.lowercased().hasPrefix("filename*=") {
                var val = String(part.dropFirst("filename*=".count))
                if let range = val.range(of: "''") {
                    val = String(val[range.upperBound...])
                }
                val = val.trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                if let decoded = val.removingPercentEncoding, !decoded.isEmpty {
                    return sanitize(decoded)
                }
            }
        }

        for part in parts {
            if part.lowercased().hasPrefix("filename=") {
                let val = String(part.dropFirst("filename=".count))
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
                if !val.isEmpty {
                    return sanitize(val)
                }
            }
        }
        return nil
    }
}
