import XCTest
@testable import ZTEPlusToolCore

final class ZTEPlusToolCoreTests: XCTestCase {
    func testBootstrapRetryBudgetSurvivesViewUpdates() {
        var startup = BootstrapRetry()
        let url = URL(string: "http://127.0.0.1:41234/")!
        XCTAssertTrue(startup.begin(url))
        XCTAssertEqual(startup.nextDelay(), 0.6)
        XCTAssertFalse(startup.begin(url))
        XCTAssertEqual(startup.nextDelay(), 1.2)
        XCTAssertFalse(startup.begin(url))
        XCTAssertNil(startup.nextDelay())
        XCTAssertTrue(startup.begin(url.appendingPathComponent("new")))
        XCTAssertEqual(startup.nextDelay(), 0.6)
    }

    func testCanonicalBundleIDAndBuildNumber() {
        XCTAssertEqual(AppIdentity.bundleIdentifier, "io.github.miohalationm.zteplustool")
        XCTAssertEqual(AppIdentity.buildNumber(from: "v2.3.5"), 20305)
        XCTAssertEqual(AppIdentity.buildNumber(from: "2.3.5-beta.1"), 20305)
        XCTAssertEqual(AppIdentity.buildNumber(from: "invalid"), 1)
    }

    func testNavigationPolicyAllowsOnlyOwnLoopbackPort() {
        let own = URL(string: "http://127.0.0.1:41234/?token=abc")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: own, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: false),
            .allowLocal
        )

        let wrongPort = URL(string: "http://127.0.0.1:9999/")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: wrongPort, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: false),
            .cancel
        )

        let routerConsole = URL(string: "http://192.168.5.1:9099/")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: routerConsole, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: true),
            .openExternal(routerConsole)
        )

        let github = URL(string: "https://github.com/MiohalationM/zteplus")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: github, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: true),
            .openExternal(github)
        )

        let jsURL = URL(string: "javascript:alert(1)")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: jsURL, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: false),
            .cancel
        )

        let fileURL = URL(string: "file:///etc/passwd")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: fileURL, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: false),
            .cancel
        )
    }

    func testNavigationPolicyDownloadClassification() {
        let backup = URL(string: "http://127.0.0.1:41234/api/backups/download?path=foo/config.bin")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: backup, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: false),
            .downloadLocal
        )

        let migration = URL(string: "http://127.0.0.1:41234/api/migration/export")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: migration, allowedPort: 41234, shouldPerformDownload: true, isTargetBlank: false),
            .downloadLocal
        )

        for query in ["true", "0&download=1", ""] {
            let url = URL(string: "http://127.0.0.1:41234/api/diagnostics?download=\(query)")!
            XCTAssertFalse(NavigationPolicy.isExplicitDownloadURL(url))
        }
        for mime in [nil, "text/html", "application/json", "application/problem+json"] {
            XCTAssertFalse(NavigationPolicy.isValidDownloadResponse(url: backup, allowedPort: 41234, statusCode: 200, contentDisposition: "inline; attachment", mimeType: mime))
        }
        XCTAssertTrue(NavigationPolicy.isValidDownloadResponse(url: backup, allowedPort: 41234, statusCode: 200, contentDisposition: nil, mimeType: "application/octet-stream"))
        let diagDownload = URL(string: "http://127.0.0.1:41234/api/diagnostics?download=1")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: diagDownload, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: false),
            .downloadLocal
        )

        let diagJSON = URL(string: "http://127.0.0.1:41234/api/diagnostics")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: diagJSON, allowedPort: 41234, shouldPerformDownload: false, isTargetBlank: false),
            .allowLocal
        )

        // External download URL must never trigger WKDownload inside our WebView.
        let extZip = URL(string: "https://example.com/evil.zip")!
        XCTAssertEqual(
            NavigationPolicy.decideNavigation(url: extZip, allowedPort: 41234, shouldPerformDownload: true, isTargetBlank: false),
            .openExternal(extZip)
        )
        XCTAssertEqual(
            NavigationPolicy.decideResponse(url: extZip, allowedPort: 41234, canShowMIMEType: false, contentDisposition: "attachment; filename=evil.zip"),
            .cancel
        )
        XCTAssertEqual(
            NavigationPolicy.decideResponse(url: backup, allowedPort: 41234, canShowMIMEType: true, contentDisposition: "attachment; filename=\"config.bin\""),
            .downloadLocal
        )
    }

    func testFilenameSanitizerBlocksTraversalAndControlChars() {
        XCTAssertEqual(FilenameSanitizer.sanitize("../../etc/passwd"), "passwd")
        XCTAssertEqual(FilenameSanitizer.sanitize("..\\..\\Windows\\win.ini"), "win.ini")
        XCTAssertEqual(FilenameSanitizer.sanitize(".hidden"), "hidden")
        XCTAssertEqual(FilenameSanitizer.sanitize("   .hidden  "), "hidden")
        XCTAssertEqual(FilenameSanitizer.sanitize("..."), FilenameSanitizer.defaultFilename)
        XCTAssertEqual(FilenameSanitizer.sanitize("bad\u{0000}\u{202E}name:1.zip"), "badname_1.zip")
        let longCJK = String(repeating: "备份文件", count: 25) + ".zip"
        let sanitizedCJK = FilenameSanitizer.sanitize(longCJK)
        XCTAssertLessThanOrEqual(sanitizedCJK.utf8.count, FilenameSanitizer.maxLength)
        XCTAssertTrue(sanitizedCJK.hasSuffix(".zip"))
        let emojiName = String(repeating: "🔧", count: 40) + ".md"
        let sanitizedEmoji = FilenameSanitizer.sanitize(emojiName)
        XCTAssertLessThanOrEqual(sanitizedEmoji.utf8.count, FilenameSanitizer.maxLength)
        XCTAssertTrue(sanitizedEmoji.hasSuffix(".md"))
        XCTAssertTrue(
            NavigationPolicy.isValidDownloadResponse(
                url: URL(string: "http://127.0.0.1:41234/api/backups/download?path=a/config.bin"),
                allowedPort: 41234,
                statusCode: 200,
                contentDisposition: "attachment; filename=\"config.bin\""
            )
        )
        XCTAssertFalse(
            NavigationPolicy.isValidDownloadResponse(
                url: URL(string: "http://127.0.0.1:41234/api/backups/download?path=a/config.bin"),
                allowedPort: 41234,
                statusCode: 401,
                contentDisposition: nil
            )
        )
        XCTAssertFalse(
            NavigationPolicy.isValidDownloadResponse(
                url: URL(string: "http://127.0.0.1:41234/api/status"),
                allowedPort: 41234,
                statusCode: 200,
                contentDisposition: "attachment; filename=\"status.json\""
            )
        )
        XCTAssertEqual(
            FilenameSanitizer.filename(fromContentDisposition: "attachment; filename=\"zteplus-backup-2026.zip\""),
            "zteplus-backup-2026.zip"
        )
        XCTAssertEqual(
            FilenameSanitizer.filename(fromContentDisposition: "attachment; filename*=UTF-8''zteplus%20report.md"),
            "zteplus report.md"
        )
    }
}
