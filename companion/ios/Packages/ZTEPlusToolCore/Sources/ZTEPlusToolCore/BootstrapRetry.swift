import Foundation

/// SwiftUI may update the same URL while a retry is pending or exhausted.
public struct BootstrapRetry {
    public private(set) var url: URL?
    private var attempts = 0

    public init() {}

    public mutating func begin(_ newURL: URL) -> Bool {
        guard url != newURL else { return false }
        url = newURL
        attempts = 0
        return true
    }

    public mutating func nextDelay() -> TimeInterval? {
        guard url != nil, attempts < 2 else { return nil }
        attempts += 1
        return Double(attempts) * 0.6
    }
}
