import Foundation
import ZTEPlusToolCore

enum ExternalBackupError: LocalizedError, Equatable {
    case unbound
    case permissionLost
    case invalidPath
    case invalidResponse(Int)
    case missingContent
    case notDirectory

    var errorDescription: String? {
        switch self {
        case .unbound:
            return "尚未绑定外置备份目录"
        case .permissionLost:
            return "外置备份目录权限已失效，请重新选择文件夹"
        case .invalidPath:
            return "仅允许从本机工具箱导出备份与私钥"
        case .invalidResponse(let code):
            return code > 0 ? "导出接口返回异常（HTTP \(code)）" : "导出接口未返回完整附件"
        case .missingContent:
            return "未获取到可导出的文件内容"
        case .notDirectory:
            return "所选位置不是可写入的文件夹"
        }
    }
}

private final class NoRedirectSessionDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Manages the user-selected iOS Files folder (via security-scoped bookmarks),
/// authenticated loopback downloads, and SHA-256 read-back verified exports.
final class ExternalBackupManager {
    static let shared = ExternalBackupManager()

    private enum Keys {
        static let bookmark = "zteplus.ext_backup.bookmark"
        static let label = "zteplus.ext_backup.label"
        static let autoSync = "zteplus.ext_backup.auto_sync"
        static let lastSyncAt = "zteplus.ext_backup.last_sync_at"
        static let lastSyncName = "zteplus.ext_backup.last_sync_name"
    }

    private let defaults = UserDefaults.standard
    private let lock = NSLock()
    private var bindingGeneration: Int = 0
    private let sessionDelegate = NoRedirectSessionDelegate()
    private lazy var session: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 60
        cfg.httpCookieStorage = nil
        cfg.urlCache = nil
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        return URLSession(configuration: cfg, delegate: sessionDelegate, delegateQueue: nil)
    }()

    private init() {}

    func stateObject() -> [String: Any] {
        let resolution = resolveBookmark(checkAccessibility: true)
        let autoSync = defaults.object(forKey: Keys.autoSync) == nil ? true : defaults.bool(forKey: Keys.autoSync)
        let lastSyncAt = defaults.string(forKey: Keys.lastSyncAt) ?? ""
        let lastSyncName = defaults.string(forKey: Keys.lastSyncName) ?? ""
        return [
            "supported": true,
            "bound": resolution.url != nil,
            "permissionLost": resolution.permissionLost,
            "label": resolution.label,
            "autoSync": autoSync,
            "lastSyncAt": lastSyncAt,
            "lastSyncName": lastSyncName,
        ]
    }

    func stateJSONString() -> String {
        let obj = stateObject()
        guard let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
              let str = String(data: data, encoding: .utf8) else {
            return #"{"supported":true,"bound":false,"permissionLost":false,"label":"","autoSync":true,"lastSyncAt":"","lastSyncName":""}"#
        }
        return str
    }

    func bindFolder(_ folderURL: URL) throws -> String {
        let accessed = folderURL.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                folderURL.stopAccessingSecurityScopedResource()
            }
        }
        let values = try folderURL.resourceValues(forKeys: [.isDirectoryKey])
        guard values.isDirectory == true else {
            throw ExternalBackupError.notDirectory
        }
        let previousURL = resolveBookmark(checkAccessibility: false).url
        let changedFolder = previousURL?.standardizedFileURL != folderURL.standardizedFileURL
        let bookmark = try folderURL.bookmarkData(
            options: .minimalBookmark,
            includingResourceValuesForKeys: nil,
            relativeTo: nil
        )
        let label = VerifiedFileExporter.formatFolderLabel(for: folderURL)
        lock.lock()
        defaults.set(bookmark, forKey: Keys.bookmark)
        defaults.set(label, forKey: Keys.label)
        if changedFolder {
            bindingGeneration &+= 1
            defaults.removeObject(forKey: Keys.lastSyncAt)
            defaults.removeObject(forKey: Keys.lastSyncName)
        }
        if defaults.object(forKey: Keys.autoSync) == nil {
            defaults.set(true, forKey: Keys.autoSync)
        }
        lock.unlock()
        return label
    }

    func clearFolder() {
        lock.lock()
        bindingGeneration &+= 1
        defaults.removeObject(forKey: Keys.bookmark)
        defaults.removeObject(forKey: Keys.label)
        defaults.removeObject(forKey: Keys.lastSyncAt)
        defaults.removeObject(forKey: Keys.lastSyncName)
        lock.unlock()
    }

    func setAutoSync(_ enabled: Bool) {
        lock.lock()
        defaults.set(enabled, forKey: Keys.autoSync)
        lock.unlock()
    }

    func fetchLoopbackAttachment(
        rawPath: String,
        allowedPort: Int,
        sessionToken: String
    ) async throws -> (data: Data, expectedLength: Int64?, filename: String) {
        let trimmed = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        guard allowedPort > 0,
              NavigationPolicy.isAllowedExportRelativePath(trimmed),
              let url = URL(string: "http://127.0.0.1:\(allowedPort)\(trimmed)"),
              NavigationPolicy.isAllowedLoopbackURL(url, allowedPort: allowedPort) else {
            throw ExternalBackupError.invalidPath
        }

        var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 60)
        req.httpMethod = "GET"
        req.setValue("identity", forHTTPHeaderField: "Accept-Encoding")
        if !sessionToken.isEmpty {
            req.setValue("Bearer \(sessionToken)", forHTTPHeaderField: "Authorization")
        }

        let (data, response) = try await session.data(for: req)
        guard let http = response as? HTTPURLResponse else {
            throw ExternalBackupError.invalidResponse(0)
        }
        let disposition = http.value(forHTTPHeaderField: "Content-Disposition")
        guard NavigationPolicy.isValidDownloadResponse(
            url: http.url ?? url,
            allowedPort: allowedPort,
            statusCode: http.statusCode,
            contentDisposition: disposition,
            mimeType: http.mimeType
        ) else {
            throw ExternalBackupError.invalidResponse(http.statusCode)
        }
        guard !data.isEmpty else {
            throw ExternalBackupError.missingContent
        }

        let expectedLen: Int64?
        if let rawLen = http.value(forHTTPHeaderField: "Content-Length"),
           let parsed = Int64(rawLen.trimmingCharacters(in: .whitespacesAndNewlines)),
           parsed > 0 {
            expectedLen = parsed
        } else if http.expectedContentLength > 0 {
            expectedLen = http.expectedContentLength
        } else {
            expectedLen = nil
        }

        let filename = FilenameSanitizer.filename(fromContentDisposition: disposition)
            ?? NavigationPolicy.suggestExportFilename(
                fromRelativePath: trimmed,
                utcCompactStamp: Self.utcCompactStamp()
            )
        return (data, expectedLen, filename)
    }

    func exportToTemporaryFile(
        rawPath: String,
        allowedPort: Int,
        sessionToken: String
    ) async throws -> (dirURL: URL, fileURL: URL) {
        let fetched = try await fetchLoopbackAttachment(
            rawPath: rawPath,
            allowedPort: allowedPort,
            sessionToken: sessionToken
        )
        let exportDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("zteplus-exports", isDirectory: true)
            .appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(
            at: exportDir,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        let destURL = exportDir.appendingPathComponent(
            FilenameSanitizer.sanitize(fetched.filename),
            isDirectory: false
        )
        do {
            try VerifiedFileExporter.writeAndVerify(
                data: fetched.data,
                expectedLength: fetched.expectedLength,
                to: destURL
            )
        } catch {
            try? FileManager.default.removeItem(at: exportDir)
            throw error
        }
        return (exportDir, destURL)
    }

    func syncToBoundFolder(
        rawPath: String,
        allowedPort: Int,
        sessionToken: String
    ) async throws -> (filename: String, recorded: Bool) {
        let resolution = resolveBookmark(checkAccessibility: false)
        guard let folderURL = resolution.url else {
            throw resolution.permissionLost ? ExternalBackupError.permissionLost : ExternalBackupError.unbound
        }
        let expectedGeneration = resolution.generation

        let fetched = try await fetchLoopbackAttachment(
            rawPath: rawPath,
            allowedPort: allowedPort,
            sessionToken: sessionToken
        )

        let savedName: String = try await Task.detached(priority: .userInitiated) {
            let accessed = folderURL.startAccessingSecurityScopedResource()
            defer {
                if accessed {
                    folderURL.stopAccessingSecurityScopedResource()
                }
            }
            let values = try? folderURL.resourceValues(forKeys: [.isDirectoryKey])
            guard values?.isDirectory == true else {
                throw ExternalBackupError.permissionLost
            }
            let destURL = VerifiedFileExporter.uniqueDestinationURL(
                in: folderURL,
                preferredFilename: fetched.filename
            )
            var coordinatorError: NSError?
            var writeError: Error?
            let coordinator = NSFileCoordinator(filePresenter: nil)
            coordinator.coordinate(writingItemAt: destURL, options: .forReplacing, error: &coordinatorError) { coordinatedURL in
                do {
                    try VerifiedFileExporter.writeAndVerify(
                        data: fetched.data,
                        expectedLength: fetched.expectedLength,
                        to: coordinatedURL
                    )
                } catch {
                    writeError = error
                }
            }
            if let coordinatorError {
                throw coordinatorError
            }
            if let writeError {
                throw writeError
            }
            return destURL.lastPathComponent
        }.value

        let iso = Self.utcIsoTimestamp()
        let recorded = recordLastSync(iso: iso, filename: savedName, expectedGeneration: expectedGeneration)
        return (savedName, recorded)
    }

    private func recordLastSync(iso: String, filename: String, expectedGeneration: Int) -> Bool {
        lock.withLock {
            guard bindingGeneration == expectedGeneration, defaults.data(forKey: Keys.bookmark) != nil else {
                return false
            }
            defaults.set(iso, forKey: Keys.lastSyncAt)
            defaults.set(filename, forKey: Keys.lastSyncName)
            return true
        }
    }

    private func resolveBookmark(checkAccessibility: Bool) -> (url: URL?, label: String, permissionLost: Bool, generation: Int) {
        lock.lock()
        let bookmarkData = defaults.data(forKey: Keys.bookmark)
        let cachedLabel = defaults.string(forKey: Keys.label) ?? ""
        let generation = bindingGeneration
        lock.unlock()

        guard let bookmarkData, !bookmarkData.isEmpty else {
            return (nil, "", false, generation)
        }
        var isStale = false
        guard let url = try? URL(
            resolvingBookmarkData: bookmarkData,
            options: [],
            relativeTo: nil,
            bookmarkDataIsStale: &isStale
        ) else {
            return (nil, "", true, generation)
        }

        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                url.stopAccessingSecurityScopedResource()
            }
        }
        if checkAccessibility {
            let values = try? url.resourceValues(forKeys: [.isDirectoryKey])
            guard values?.isDirectory == true else {
                return (nil, "", true, generation)
            }
        }
        if isStale, let refreshed = try? url.bookmarkData(
            options: .minimalBookmark,
            includingResourceValuesForKeys: nil,
            relativeTo: nil
        ) {
            lock.lock()
            if bindingGeneration == generation {
                defaults.set(refreshed, forKey: Keys.bookmark)
            }
            lock.unlock()
        }
        let label = cachedLabel.isEmpty ? VerifiedFileExporter.formatFolderLabel(for: url) : cachedLabel
        return (url, label, false, generation)
    }

    private static func utcCompactStamp() -> String {
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        fmt.dateFormat = "yyyyMMdd-HHmmss"
        return fmt.string(from: Date())
    }

    private static func utcIsoTimestamp() -> String {
        let fmt = ISO8601DateFormatter()
        fmt.formatOptions = [.withInternetDateTime]
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        return fmt.string(from: Date())
    }
}
