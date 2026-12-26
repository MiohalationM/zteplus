import Foundation

/// Strict URL classification for the embedded loopback WKWebView.
///
/// Only the app's own loopback HTTP server (`http://127.0.0.1:<allowedPort>`)
/// may render inside the privileged WebView or trigger local file downloads.
/// External http/https links (router `:9099`, GitHub, docs) open in Safari;
/// all other schemes are blocked.
public enum NavigationDecision: Equatable {
    case allowLocal
    case downloadLocal
    case openExternal(URL)
    case cancel
}

public enum NavigationPolicy {
    public static let localDownloadPaths: Set<String> = [
        "/api/backups/download",
        "/api/migration/export",
        "/api/diagnostics",
    ]

    /// Returns true only when `url` targets `http://127.0.0.1:<allowedPort>`.
    public static func isAllowedLoopbackURL(_ url: URL?, allowedPort: Int) -> Bool {
        guard allowedPort > 0, let url else { return false }
        guard let scheme = url.scheme?.lowercased(), scheme == "http" else { return false }
        guard let host = url.host?.lowercased(), host == "127.0.0.1" else { return false }
        guard let port = url.port, port == allowedPort else { return false }
        return true
    }

    /// Classifies a top-level navigation action.
    public static func decideNavigation(
        url: URL?,
        allowedPort: Int,
        shouldPerformDownload: Bool,
        isTargetBlank: Bool
    ) -> NavigationDecision {
        guard let url, let scheme = url.scheme?.lowercased() else {
            return .cancel
        }

        if isAllowedLoopbackURL(url, allowedPort: allowedPort) {
            if shouldPerformDownload || isExplicitDownloadURL(url) {
                return .downloadLocal
            }
            if isTargetBlank {
                return .allowLocal
            }
            return .allowLocal
        }

        if scheme == "http" || scheme == "https" {
            guard let host = url.host?.lowercased(), !host.isEmpty else {
                return .cancel
            }
            if host == "127.0.0.1" || host == "localhost" || host == "::1" || host == "[::1]" {
                return .cancel
            }
            return .openExternal(url)
        }

        return .cancel
    }

    /// Classifies a navigation response from the loopback server.
    public static func decideResponse(
        url: URL?,
        allowedPort: Int,
        canShowMIMEType: Bool,
        contentDisposition: String?
    ) -> NavigationDecision {
        guard isAllowedLoopbackURL(url, allowedPort: allowedPort) else {
            return .cancel
        }
        if hasAttachmentDisposition(contentDisposition) || !canShowMIMEType {
            return .downloadLocal
        }
        return .allowLocal
    }

    public static func isAllowedDownloadPath(_ url: URL?) -> Bool {
        guard let url else { return false }
        return localDownloadPaths.contains(url.path)
    }

    /// Classifies a WKDownload response before saving/sharing on iOS.
    /// Rejects non-200 HTTP errors (such as 401/404 JSON) and non-allowlisted paths.
    public static func isValidDownloadResponse(
        url: URL?,
        allowedPort: Int,
        statusCode: Int,
        contentDisposition: String?,
        mimeType: String? = nil
    ) -> Bool {
        guard statusCode == 200 else { return false }
        guard isAllowedLoopbackURL(url, allowedPort: allowedPort) else { return false }
        guard let url, isAllowedDownloadPath(url) else { return false }
        guard isExplicitDownloadURL(url) else { return false }
        if hasAttachmentDisposition(contentDisposition) { return true }
        let type = mimeType?.components(separatedBy: ";").first?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        switch type {
        case "application/octet-stream", "application/zip", "application/x-zip-compressed", "text/markdown", "text/plain":
            return true
        default:
            return false
        }
    }

    public static func isExplicitDownloadURL(_ url: URL) -> Bool {
        let path = url.path
        if path == "/api/backups/download" || path == "/api/migration/export" {
            return true
        }
        if path == "/api/diagnostics" {
            if let comps = URLComponents(url: url, resolvingAgainstBaseURL: false),
               let items = comps.queryItems,
               items.first(where: { $0.name == "download" })?.value == "1" {
                return true
            }
        }
        return false
    }

    public static func hasAttachmentDisposition(_ header: String?) -> Bool {
        guard let header else { return false }
        let trimmed = header.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return trimmed == "attachment" || trimmed.hasPrefix("attachment;")
    }
}
