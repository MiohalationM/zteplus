import CryptoKit
import Foundation

public enum VerifiedExportError: LocalizedError, Equatable {
    case emptyPayload
    case lengthMismatch(expected: Int64, actual: Int)
    case readbackMismatch
    case writeFailed(String)

    public var errorDescription: String? {
        switch self {
        case .emptyPayload:
            return "导出内容为空"
        case .lengthMismatch:
            return "导出文件长度不一致"
        case .readbackMismatch:
            return "文件写入后回读校验不一致"
        case .writeFailed(let detail):
            return detail.isEmpty ? "无法写入目标文件" : detail
        }
    }
}

/// Writes exported backup/key bytes and verifies exact length + SHA-256 by
/// reading back uncached from disk. Removes the destination file on verification
/// failure so no corrupt partial artifact is left behind.
public enum VerifiedFileExporter {
    public static func writeAndVerify(
        data: Data,
        expectedLength: Int64?,
        to destinationURL: URL
    ) throws {
        guard !data.isEmpty else {
            throw VerifiedExportError.emptyPayload
        }
        if let expectedLength, expectedLength > 0, Int64(data.count) != expectedLength {
            throw VerifiedExportError.lengthMismatch(expected: expectedLength, actual: data.count)
        }

        let expectedDigest = Data(SHA256.hash(data: data))
        do {
            do {
                try data.write(to: destinationURL, options: [.atomic])
            } catch {
                // Some third-party iOS FileProvider extensions reject atomic temp-file
                // replacement; fall back to direct write and rely on strict readback.
                try data.write(to: destinationURL, options: [])
            }
        } catch {
            try? FileManager.default.removeItem(at: destinationURL)
            throw VerifiedExportError.writeFailed(error.localizedDescription)
        }

        do {
            let readBack = try Data(contentsOf: destinationURL, options: [.uncached])
            guard readBack.count == data.count else {
                try? FileManager.default.removeItem(at: destinationURL)
                throw VerifiedExportError.readbackMismatch
            }
            let actualDigest = Data(SHA256.hash(data: readBack))
            guard actualDigest == expectedDigest else {
                try? FileManager.default.removeItem(at: destinationURL)
                throw VerifiedExportError.readbackMismatch
            }
        } catch let err as VerifiedExportError {
            throw err
        } catch {
            try? FileManager.default.removeItem(at: destinationURL)
            throw VerifiedExportError.readbackMismatch
        }
    }

    /// Resolves a collision-free file URL inside `folderURL` (e.g. appending
    /// ` (1)`, ` (2)` before the file extension) so newer syncs never overwrite
    /// older verified backup archives.
    public static func uniqueDestinationURL(
        in folderURL: URL,
        preferredFilename: String,
        fileManager: FileManager = .default
    ) -> URL {
        let safeName = FilenameSanitizer.sanitize(preferredFilename)
        let first = folderURL.appendingPathComponent(safeName, isDirectory: false)
        if !fileManager.fileExists(atPath: first.path) {
            return first
        }
        let nsName = safeName as NSString
        let ext = nsName.pathExtension
        let stem = nsName.deletingPathExtension
        for index in 1...999 {
            let candidateName = ext.isEmpty ? "\(stem) (\(index))" : "\(stem) (\(index)).\(ext)"
            let candidate = folderURL.appendingPathComponent(candidateName, isDirectory: false)
            if !fileManager.fileExists(atPath: candidate.path) {
                return candidate
            }
        }
        return folderURL.appendingPathComponent("\(UUID().uuidString)-\(safeName)", isDirectory: false)
    }

    /// Formats a user-selected iOS Files folder URL into a friendly label
    /// without exposing raw sandbox container UUID paths.
    public static func formatFolderLabel(for url: URL) -> String {
        let rawPath = url.path
        if let range = rawPath.range(of: "/com~apple~CloudDocs/") {
            let sub = String(rawPath[range.upperBound...]).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            return sub.isEmpty ? "iCloud 云盘" : "iCloud 云盘 / \(sub)"
        }
        if rawPath.hasSuffix("/com~apple~CloudDocs") {
            return "iCloud 云盘"
        }
        if let range = rawPath.range(of: "/File Provider Storage/") {
            let sub = String(rawPath[range.upperBound...]).trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !sub.isEmpty {
                return "我的 iPhone / \(sub)"
            }
        }
        let name = url.lastPathComponent.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.isEmpty || name == "/" {
            return "已选文件夹"
        }
        let parent = url.deletingLastPathComponent().lastPathComponent
        if !parent.isEmpty && parent != "/" && parent.count <= 24 && !parent.contains("-") {
            return "\(parent) / \(name)"
        }
        return "文件 / \(name)"
    }
}
