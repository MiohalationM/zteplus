import SwiftUI
import UIKit
import UniformTypeIdentifiers
import WebKit
import ZTEPlusToolCore

private final class WeakScriptMessageHandler: NSObject, WKScriptMessageHandler {
    weak var target: WKScriptMessageHandler?

    init(target: WKScriptMessageHandler) {
        self.target = target
    }

    func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
        target?.userContentController(userContentController, didReceive: message)
    }
}

struct CompanionWebView: UIViewRepresentable {
    private static let bridgeHandlerName = "zteplusMobile"

    let url: URL
    let allowedPort: Int
    let sessionToken: String
    let resumeSequence: Int
    let onToast: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(
            allowedPort: allowedPort,
            sessionToken: sessionToken,
            resumeSequence: resumeSequence,
            onToast: onToast
        )
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        config.defaultWebpagePreferences.allowsContentJavaScript = true
        config.allowsInlineMediaPlayback = true

        let controller = config.userContentController
        controller.add(WeakScriptMessageHandler(target: context.coordinator), name: Self.bridgeHandlerName)
        let initialStateJSON = ExternalBackupManager.shared.stateJSONString()
        let bridgeScript = WKUserScript(
            source: Self.makeBridgeBootstrapScript(initialStateJSON: initialStateJSON),
            injectionTime: .atDocumentStart,
            forMainFrameOnly: true
        )
        controller.addUserScript(bridgeScript)

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.isOpaque = false
        let bg = UIColor(named: "BrandBackground") ?? .systemBackground
        webView.backgroundColor = bg
        webView.scrollView.backgroundColor = bg
        webView.scrollView.contentInsetAdjustmentBehavior = .never
        webView.allowsBackForwardNavigationGestures = true
        webView.allowsLinkPreview = false

        context.coordinator.webView = webView
        context.coordinator.loadIfNeeded(url: url, allowedPort: allowedPort, into: webView)
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        context.coordinator.allowedPort = allowedPort
        context.coordinator.sessionToken = sessionToken
        context.coordinator.onToast = onToast
        context.coordinator.loadIfNeeded(url: url, allowedPort: allowedPort, into: webView)
        context.coordinator.notifyResumeIfNeeded(resumeSequence, in: webView)
    }

    static func dismantleUIView(_ webView: WKWebView, coordinator: Coordinator) {
        webView.stopLoading()
        webView.configuration.userContentController.removeScriptMessageHandler(forName: bridgeHandlerName)
        webView.configuration.userContentController.removeAllUserScripts()
        webView.navigationDelegate = nil
        webView.uiDelegate = nil
        coordinator.teardown()
        coordinator.webView = nil
    }

    private static func makeBridgeBootstrapScript(initialStateJSON: String) -> String {
        let quotedState = Self.jsStringLiteral(initialStateJSON)
        return """
        (function () {
          var handler = window.webkit && window.webkit.messageHandlers && window.webkit.messageHandlers.\(bridgeHandlerName);
          if (!handler || typeof handler.postMessage !== "function") { return; }
          var cachedState = \(quotedState);
          window.__zteplusSetMobileExtState = function (nextJSON) {
            if (typeof nextJSON === "string" && nextJSON) { cachedState = nextJSON; }
          };
          window.ZTEPlusMobile = {
            getExternalBackupState: function () { return cachedState; },
            saveExport: function (path) {
              handler.postMessage({ action: "saveExport", path: String(path || "") });
            },
            pickExternalDir: function () {
              handler.postMessage({ action: "pickExternalDir" });
            },
            clearExternalDir: function () {
              handler.postMessage({ action: "clearExternalDir" });
            },
            setExternalAutoSync: function (enabled) {
              try {
                var parsed = JSON.parse(cachedState);
                parsed.autoSync = !!enabled;
                cachedState = JSON.stringify(parsed);
              } catch (e) {}
              handler.postMessage({ action: "setExternalAutoSync", enabled: !!enabled });
            },
            syncExternalBackup: function (path, isAuto) {
              handler.postMessage({ action: "syncExternalBackup", path: String(path || ""), auto: !!isAuto });
            }
          };
        })();
        """
    }

    fileprivate static func jsStringLiteral(_ raw: String) -> String {
        if let data = try? JSONSerialization.data(withJSONObject: [raw], options: []),
           let arr = String(data: data, encoding: .utf8),
           arr.count >= 2 {
            return String(arr.dropFirst().dropLast())
        }
        return "\"\""
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate, WKScriptMessageHandler, UIDocumentPickerDelegate {
        var allowedPort: Int
        var sessionToken: String
        var onToast: (String) -> Void
        weak var webView: WKWebView?

        private var startup = BootstrapRetry()
        private var retryWorkItem: DispatchWorkItem?
        private var lastResumeSequence: Int
        private var activeDownloads: [ObjectIdentifier: (download: WKDownload, dirURL: URL?, fileURL: URL?)] = [:]
        private var pendingCleanupDirs: Set<URL> = []
        private var exportTask: Task<Void, Never>?
        private var pendingAutoSyncPath: String?

        init(allowedPort: Int, sessionToken: String, resumeSequence: Int, onToast: @escaping (String) -> Void) {
            self.lastResumeSequence = resumeSequence
            self.allowedPort = allowedPort
            self.sessionToken = sessionToken
            self.onToast = onToast
        }

        deinit {
            teardown()
        }

        func loadIfNeeded(url: URL, allowedPort: Int, into webView: WKWebView) {
            guard NavigationPolicy.isAllowedLoopbackURL(url, allowedPort: allowedPort) else { return }
            guard startup.begin(url) else { return }
            retryWorkItem?.cancel()
            retryWorkItem = nil
            loadBootstrapURL(url, into: webView)
        }

        func notifyResumeIfNeeded(_ sequence: Int, in webView: WKWebView) {
            guard sequence != lastResumeSequence else { return }
            lastResumeSequence = sequence
            guard let currentURL = webView.url,
                  NavigationPolicy.isAllowedLoopbackURL(currentURL, allowedPort: allowedPort) else {
                return
            }
            webView.evaluateJavaScript("window.__zteplusOnAppActive && window.__zteplusOnAppActive();", completionHandler: nil)
        }

        private func loadBootstrapURL(_ url: URL, into webView: WKWebView) {
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
            req.httpShouldHandleCookies = true
            webView.load(req)
        }

        func teardown() {
            retryWorkItem?.cancel()
            retryWorkItem = nil
            exportTask?.cancel()
            exportTask = nil
            pendingAutoSyncPath = nil
            let entries = Array(activeDownloads.values)
            activeDownloads.removeAll()
            for entry in entries {
                entry.download.cancel(nil)
                if let dirURL = entry.dirURL {
                    try? FileManager.default.removeItem(at: dirURL)
                }
            }
            for dirURL in pendingCleanupDirs {
                try? FileManager.default.removeItem(at: dirURL)
            }
            pendingCleanupDirs.removeAll()
        }

        // MARK: - WKNavigationDelegate

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            retryWorkItem?.cancel()
            retryWorkItem = nil
        }

        func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
            handleLoadFailure(error, in: webView)
        }

        func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
            handleLoadFailure(error, in: webView)
        }

        private func handleLoadFailure(_ error: Error, in webView: WKWebView) {
            let nsErr = error as NSError
            if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled {
                return
            }
            // WebKit emits FrameLoadInterruptedByPolicyChange (102) when a link transitions to WKDownload.
            if nsErr.domain == "WebKitErrorDomain" && nsErr.code == 102 {
                return
            }
            guard let bootstrap = startup.url,
                  NavigationPolicy.isAllowedLoopbackURL(bootstrap, allowedPort: allowedPort) else {
                return
            }
            if let delay = startup.nextDelay() {
                retryWorkItem?.cancel()
                let item = DispatchWorkItem { [weak self, weak webView] in
                    guard let self, let webView, self.startup.url == bootstrap else { return }
                    self.loadBootstrapURL(bootstrap, into: webView)
                }
                retryWorkItem = item
                DispatchQueue.main.asyncAfter(deadline: .now() + delay, execute: item)
            } else {
                onToast("本地界面加载失败，请重新打开应用重试。")
            }
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            let isTargetBlank = navigationAction.targetFrame == nil
            let decision = NavigationPolicy.decideNavigation(
                url: navigationAction.request.url,
                allowedPort: allowedPort,
                shouldPerformDownload: navigationAction.shouldPerformDownload,
                isTargetBlank: isTargetBlank
            )

            switch decision {
            case .allowLocal:
                decisionHandler(.allow)
            case .downloadLocal:
                decisionHandler(.download)
            case .openExternal(let externalURL):
                decisionHandler(.cancel)
                openExternal(externalURL)
            case .cancel:
                decisionHandler(.cancel)
            }
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationResponse: WKNavigationResponse,
            decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void
        ) {
            let httpResp = navigationResponse.response as? HTTPURLResponse
            let disposition = httpResp?.value(forHTTPHeaderField: "Content-Disposition")
            let decision = NavigationPolicy.decideResponse(
                url: navigationResponse.response.url,
                allowedPort: allowedPort,
                canShowMIMEType: navigationResponse.canShowMIMEType,
                contentDisposition: disposition
            )

            switch decision {
            case .allowLocal:
                decisionHandler(.allow)
            case .downloadLocal:
                if let httpResp, !NavigationPolicy.isValidDownloadResponse(
                    url: navigationResponse.response.url,
                    allowedPort: allowedPort,
                    statusCode: httpResp.statusCode,
                    contentDisposition: disposition,
                    mimeType: httpResp.mimeType
                ) {
                    decisionHandler(.cancel)
                    onToast("导出文件失败（HTTP \(httpResp.statusCode)），请刷新页面后重试。")
                    return
                }
                decisionHandler(.download)
            case .openExternal, .cancel:
                decisionHandler(.cancel)
            }
        }

        func webView(_ webView: WKWebView, navigationAction: WKNavigationAction, didBecome download: WKDownload) {
            attach(download: download)
        }

        func webView(_ webView: WKWebView, navigationResponse: WKNavigationResponse, didBecome download: WKDownload) {
            attach(download: download)
        }

        func webViewWebContentProcessDidTerminate(_ webView: WKWebView) {
            // Re-bootstrap with the authenticated startup URL (?token=...) so
            // session cookies are cleanly re-established after a WebContent crash.
            if let bootstrap = startup.url,
               NavigationPolicy.isAllowedLoopbackURL(bootstrap, allowedPort: allowedPort) {
                loadBootstrapURL(bootstrap, into: webView)
            }
        }

        // MARK: - WKUIDelegate

        func webView(
            _ webView: WKWebView,
            createWebViewWith configuration: WKWebViewConfiguration,
            for navigationAction: WKNavigationAction,
            windowFeatures: WKWindowFeatures
        ) -> WKWebView? {
            let decision = NavigationPolicy.decideNavigation(
                url: navigationAction.request.url,
                allowedPort: allowedPort,
                shouldPerformDownload: navigationAction.shouldPerformDownload,
                isTargetBlank: true
            )
            switch decision {
            case .openExternal(let externalURL):
                openExternal(externalURL)
            case .allowLocal:
                webView.load(navigationAction.request)
            case .downloadLocal, .cancel:
                break
            }
            return nil
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptAlertPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping () -> Void
        ) {
            guard let presenter = presentableViewController() else {
                completionHandler()
                return
            }
            let alert = UIAlertController(title: AppIdentity.displayName, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "确定", style: .default) { _ in completionHandler() })
            presenter.present(alert, animated: true)
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptConfirmPanelWithMessage message: String,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping (Bool) -> Void
        ) {
            guard let presenter = presentableViewController() else {
                completionHandler(false)
                return
            }
            let alert = UIAlertController(title: AppIdentity.displayName, message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "取消", style: .cancel) { _ in completionHandler(false) })
            alert.addAction(UIAlertAction(title: "确定", style: .default) { _ in completionHandler(true) })
            presenter.present(alert, animated: true)
        }

        func webView(
            _ webView: WKWebView,
            runJavaScriptTextInputPanelWithPrompt prompt: String,
            defaultText: String?,
            initiatedByFrame frame: WKFrameInfo,
            completionHandler: @escaping (String?) -> Void
        ) {
            guard let presenter = presentableViewController() else {
                completionHandler(nil)
                return
            }
            let alert = UIAlertController(title: AppIdentity.displayName, message: prompt, preferredStyle: .alert)
            alert.addTextField { tf in tf.text = defaultText }
            alert.addAction(UIAlertAction(title: "取消", style: .cancel) { _ in completionHandler(nil) })
            alert.addAction(UIAlertAction(title: "确定", style: .default) { [weak alert] _ in
                completionHandler(alert?.textFields?.first?.text)
            })
            presenter.present(alert, animated: true)
        }

        // MARK: - WKDownloadDelegate

        private func attach(download: WKDownload) {
            let key = ObjectIdentifier(download)
            activeDownloads[key] = (download, nil, nil)
            download.delegate = self
        }

        func download(
            _ download: WKDownload,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            decisionHandler: @escaping (WKDownload.RedirectPolicy) -> Void
        ) {
            // Never allow a local download to redirect off-origin or outside allowlisted paths.
            if NavigationPolicy.isAllowedLoopbackURL(request.url, allowedPort: allowedPort) &&
                NavigationPolicy.isAllowedDownloadPath(request.url) {
                decisionHandler(.allow)
            } else {
                decisionHandler(.cancel)
            }
        }

        func download(
            _ download: WKDownload,
            decideDestinationUsing response: URLResponse,
            suggestedFilename: String,
            completionHandler: @escaping (URL?) -> Void
        ) {
            let httpResp = response as? HTTPURLResponse
            let statusCode = httpResp?.statusCode ?? 0
            let disposition = httpResp?.value(forHTTPHeaderField: "Content-Disposition")
            guard NavigationPolicy.isValidDownloadResponse(
                url: response.url,
                allowedPort: allowedPort,
                statusCode: statusCode,
                contentDisposition: disposition,
                mimeType: response.mimeType
            ) else {
                onToast(statusCode > 0 && statusCode != 200
                        ? "导出文件失败（HTTP \(statusCode)），请确认会话有效或存在可导出文件。"
                        : "已拦截不合规的导出响应。")
                completionHandler(nil)
                return
            }

            let name = FilenameSanitizer.filename(fromContentDisposition: disposition)
                ?? FilenameSanitizer.sanitize(suggestedFilename)

            let exportDir = FileManager.default.temporaryDirectory
                .appendingPathComponent("zteplus-exports", isDirectory: true)
                .appendingPathComponent(UUID().uuidString, isDirectory: true)
            do {
                try FileManager.default.createDirectory(
                    at: exportDir,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
                let destURL = exportDir.appendingPathComponent(name, isDirectory: false)
                let key = ObjectIdentifier(download)
                activeDownloads[key] = (download, exportDir, destURL)
                completionHandler(destURL)
            } catch {
                onToast("无法准备导出临时文件：\(error.localizedDescription)")
                completionHandler(nil)
            }
        }

        func downloadDidFinish(_ download: WKDownload) {
            let key = ObjectIdentifier(download)
            let entry = activeDownloads.removeValue(forKey: key)
            guard let fileURL = entry?.fileURL else { return }
            let dirURL = entry?.dirURL
            if let dirURL {
                pendingCleanupDirs.insert(dirURL)
            }

            DispatchQueue.main.async { [weak self] in
                guard let self else {
                    if let dirURL {
                        try? FileManager.default.removeItem(at: dirURL)
                    }
                    return
                }
                self.presentExportSheet(for: fileURL, cleanupDir: dirURL)
            }
        }

        func download(_ download: WKDownload, didFailWithError error: Error, resumeData: Data?) {
            let key = ObjectIdentifier(download)
            if let dirURL = activeDownloads.removeValue(forKey: key)?.dirURL {
                try? FileManager.default.removeItem(at: dirURL)
            }
            let nsErr = error as NSError
            if nsErr.domain == NSURLErrorDomain && nsErr.code == NSURLErrorCancelled {
                return
            }
            DispatchQueue.main.async { [weak self] in
                self?.onToast("导出文件失败：\(error.localizedDescription)")
            }
        }

        // MARK: - WKScriptMessageHandler

        func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
            guard message.name == CompanionWebView.bridgeHandlerName else { return }
            guard message.frameInfo.isMainFrame,
                  NavigationPolicy.isAllowedLoopbackURL(message.frameInfo.request.url, allowedPort: allowedPort),
                  let currentURL = webView?.url,
                  NavigationPolicy.isAllowedLoopbackURL(currentURL, allowedPort: allowedPort) else {
                return
            }
            guard let body = message.body as? [String: Any],
                  let action = body["action"] as? String else {
                return
            }

            switch action {
            case "saveExport":
                let rawPath = (body["path"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                guard NavigationPolicy.isAllowedExportRelativePath(rawPath) else {
                    onToast("仅允许从本地服务导出备份或私钥文件")
                    return
                }
                startAuthenticatedExportSheet(rawPath: rawPath)

            case "pickExternalDir":
                presentFolderPicker()

            case "clearExternalDir":
                pendingAutoSyncPath = nil
                ExternalBackupManager.shared.clearFolder()
                dispatchExternalBackupEvent(event: "cleared")

            case "setExternalAutoSync":
                let enabled = (body["enabled"] as? Bool) ?? false
                ExternalBackupManager.shared.setAutoSync(enabled)
                pushExternalBackupStateOnly()

            case "syncExternalBackup":
                let rawPath = (body["path"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                let isAuto = (body["auto"] as? Bool) ?? false
                guard NavigationPolicy.isAllowedExportRelativePath(rawPath) else {
                    if !isAuto {
                        onToast("仅允许从本地服务同步备份文件")
                    }
                    return
                }
                startExternalFolderSync(rawPath: rawPath, isAuto: isAuto)

            default:
                break
            }
        }

        // MARK: - UIDocumentPickerDelegate

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            guard let folderURL = urls.first else {
                onToast("已取消选择目录")
                return
            }
            do {
                let label = try ExternalBackupManager.shared.bindFolder(folderURL)
                dispatchExternalBackupEvent(event: "bound")
                onToast("已绑定外置备份目录：\(label)")
            } catch {
                onToast("无法绑定该文件夹：\(error.localizedDescription)")
            }
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onToast("已取消选择目录")
        }

        // MARK: - External Backup & Native Authenticated Export

        private func presentFolderPicker() {
            guard let presenter = presentableViewController() else {
                onToast("当前无法打开系统文件夹选择器")
                return
            }
            let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.folder])
            picker.delegate = self
            picker.allowsMultipleSelection = false
            presenter.present(picker, animated: true)
        }

        private func drainPendingAutoSync() {
            guard exportTask == nil, let nextPath = pendingAutoSyncPath else { return }
            pendingAutoSyncPath = nil
            let state = ExternalBackupManager.shared.stateObject()
            guard (state["bound"] as? Bool) == true, (state["autoSync"] as? Bool) == true else { return }
            startExternalFolderSync(rawPath: nextPath, isAuto: true)
        }

        private func startAuthenticatedExportSheet(rawPath: String) {
            if exportTask != nil {
                onToast("请先完成当前文件导出操作")
                return
            }
            let port = allowedPort
            let token = sessionToken
            exportTask = Task { [weak self] in
                defer {
                    Task { @MainActor [weak self] in
                        self?.exportTask = nil
                        self?.drainPendingAutoSync()
                    }
                }
                do {
                    let (dirURL, fileURL) = try await ExternalBackupManager.shared.exportToTemporaryFile(
                        rawPath: rawPath,
                        allowedPort: port,
                        sessionToken: token
                    )
                    await MainActor.run { [weak self] in
                        guard let self else {
                            try? FileManager.default.removeItem(at: dirURL)
                            return
                        }
                        self.pendingCleanupDirs.insert(dirURL)
                        self.presentExportSheet(for: fileURL, cleanupDir: dirURL)
                    }
                } catch is CancellationError {
                    return
                } catch {
                    await MainActor.run { [weak self] in
                        self?.onToast("导出文件失败：\(error.localizedDescription)")
                    }
                }
            }
        }

        private func startExternalFolderSync(rawPath: String, isAuto: Bool) {
            if exportTask != nil {
                if isAuto {
                    pendingAutoSyncPath = rawPath
                } else {
                    onToast("请先完成当前文件操作")
                }
                return
            }
            let port = allowedPort
            let token = sessionToken
            exportTask = Task { [weak self] in
                defer {
                    Task { @MainActor [weak self] in
                        self?.exportTask = nil
                        self?.drainPendingAutoSync()
                    }
                }
                do {
                    let syncResult = try await ExternalBackupManager.shared.syncToBoundFolder(
                        rawPath: rawPath,
                        allowedPort: port,
                        sessionToken: token
                    )
                    await MainActor.run { [weak self] in
                        guard let self else { return }
                        guard syncResult.recorded else { return }
                        self.dispatchExternalBackupEvent(event: "synced", fileName: syncResult.filename, auto: isAuto)
                        self.onToast(isAuto ? "已自动同步迁移包到外置目录并核验通过" : "已同步迁移包到外置目录并通过核验")
                    }
                } catch is CancellationError {
                    return
                } catch let extErr as ExternalBackupError where extErr == .permissionLost {
                    await MainActor.run { [weak self] in
                        self?.dispatchExternalBackupEvent(event: "permission_lost", auto: isAuto)
                    }
                } catch {
                    await MainActor.run { [weak self] in
                        guard let self else { return }
                        self.dispatchExternalBackupEvent(
                            event: "sync_failed",
                            error: error.localizedDescription,
                            auto: isAuto
                        )
                        if !isAuto {
                            self.onToast("外置目录同步失败：\(error.localizedDescription)")
                        }
                    }
                }
            }
        }

        private func pushExternalBackupStateOnly() {
            let stateJSON = ExternalBackupManager.shared.stateJSONString()
            let quotedState = CompanionWebView.jsStringLiteral(stateJSON)
            DispatchQueue.main.async { [weak self] in
                self?.webView?.evaluateJavaScript(
                    "window.__zteplusSetMobileExtState && window.__zteplusSetMobileExtState(\(quotedState));",
                    completionHandler: nil
                )
            }
        }

        private func dispatchExternalBackupEvent(
            event: String,
            fileName: String? = nil,
            error: String? = nil,
            auto: Bool = false
        ) {
            let stateJSON = ExternalBackupManager.shared.stateJSONString()
            var payload: [String: Any] = [
                "event": event,
                "auto": auto,
            ]
            if let fileName, !fileName.isEmpty {
                payload["fileName"] = fileName
            }
            if let error, !error.isEmpty {
                payload["error"] = error
            }
            let payloadJSON: String
            if let data = try? JSONSerialization.data(withJSONObject: payload, options: []),
               let str = String(data: data, encoding: .utf8) {
                payloadJSON = str
            } else {
                payloadJSON = #"{"event":""}"#
            }
            let quotedState = CompanionWebView.jsStringLiteral(stateJSON)
            let quotedPayload = CompanionWebView.jsStringLiteral(payloadJSON)
            DispatchQueue.main.async { [weak self] in
                self?.webView?.evaluateJavaScript(
                    """
                    window.__zteplusSetMobileExtState && window.__zteplusSetMobileExtState(\(quotedState));
                    window.__zteplusExternalBackupEvent && window.__zteplusExternalBackupEvent(\(quotedPayload));
                    """,
                    completionHandler: nil
                )
            }
        }

        // MARK: - Helpers

        private func openExternal(_ url: URL) {
            DispatchQueue.main.async {
                UIApplication.shared.open(url, options: [:], completionHandler: nil)
            }
        }

        private func presentExportSheet(for fileURL: URL, cleanupDir: URL?) {
            guard let presenter = presentableViewController() else {
                cleanupExportDir(cleanupDir)
                onToast("导出文件就绪，但当前无法弹出系统分享窗口")
                return
            }
            let sheet = UIActivityViewController(activityItems: [fileURL], applicationActivities: nil)
            sheet.completionWithItemsHandler = { [weak self] _, completed, _, error in
                if let self {
                    self.cleanupExportDir(cleanupDir)
                    if let error {
                        self.onToast("导出失败：\(error.localizedDescription)")
                    } else if completed {
                        self.onToast("文件已导出并通过核验")
                    } else {
                        self.onToast("已取消导出")
                    }
                } else if let cleanupDir {
                    try? FileManager.default.removeItem(at: cleanupDir)
                }
            }
            if let popover = sheet.popoverPresentationController {
                popover.sourceView = presenter.view
                popover.sourceRect = CGRect(
                    x: presenter.view.bounds.midX,
                    y: presenter.view.bounds.midY,
                    width: 1,
                    height: 1
                )
                popover.permittedArrowDirections = []
            }
            presenter.present(sheet, animated: true)
        }

        private func cleanupExportDir(_ dirURL: URL?) {
            guard let dirURL else { return }
            pendingCleanupDirs.remove(dirURL)
            try? FileManager.default.removeItem(at: dirURL)
        }

        private func presentableViewController() -> UIViewController? {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            let window = scenes.flatMap(\.windows).first(where: \.isKeyWindow)
                ?? scenes.flatMap(\.windows).first
            var top = window?.rootViewController
            while let presented = top?.presentedViewController, !presented.isBeingDismissed {
                top = presented
            }
            guard let candidate = top, candidate.viewIfLoaded?.window != nil, !candidate.isBeingDismissed else {
                return nil
            }
            return candidate
        }
    }
}
