import Foundation

/// Single-source identity constants for the iOS ZTEPlus-Tool app.
public enum AppIdentity {
    public static let bundleIdentifier = "io.github.miohalationm.zteplustool"
    public static let displayName = "ZTEPlus 工具箱"
    public static let asciiSlug = "zteplustool"
    public static let githubURL = URL(string: "https://github.com/MiohalationM/zteplus")!
    public static let releasesURL = URL(string: "https://github.com/MiohalationM/zteplus/releases")!
    public static let websiteURL = URL(string: "https://zteplus.org")!
    public static let workDirName = "ZTEPlus"
    public static let profileDirName = "ZTEPlus-Tool"

    /// Resolves the runtime marketing version from a Bundle, falling back cleanly.
    public static func marketingVersion(in bundle: Bundle = .main) -> String {
        if let short = bundle.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String {
            let trimmed = short.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        return "2.3.5"
    }

    /// Computes a monotonic integer build number from MAJOR.MINOR.PATCH.
    public static func buildNumber(from version: String) -> Int {
        let stripped = version.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "^v", with: "", options: .regularExpression)
        let core = stripped.split(whereSeparator: { $0 == "-" || $0 == "+" }).first.map(String.init) ?? ""
        let parts = core.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 3 else { return 1 }
        return max(1, parts[0] * 10000 + parts[1] * 100 + parts[2])
    }
}
