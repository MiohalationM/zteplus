import SwiftUI
import UIKit
import WebKit
import ZTEPlusToolCore

struct CompanionWebView: UIViewRepresentable {
    let url: URL
    let allowedPort: Int
    let onToast: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(allowedPort: allowedPort, onToast: onToast)
    }

    func makeUIView(context: Context) -> WKWebView {
        let config = WKWebViewConfiguration()
        config.websiteDataStore = .default()
        config.defaultWebpagePreferences.allowsContentJavaScript = true
        config.allowsInlineMediaPlayback = true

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
        context.coordinator.onToast = onToast
        context.coordinator.loadIfNeeded(url: url, allowedPort: allowedPort, into: webView)
    }

    static func dismantleUIView(_ webView: WKWebView, coordinator: Coordinator) {
        webView.stopLoading()
        webView.navigationDelegate = nil
        webView.uiDelegate = nil
        coordinator.teardown()
        coordinator.webView = nil
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate, WKDownloadDelegate {
        var allowedPort: Int
        var onToast: (String) -> Void
        weak var webView: WKWebView?

        private var startup = BootstrapRetry()
        private var retryWorkItem: DispatchWorkItem?
        private var activeDownloads: [ObjectIdentifier: (download: WKDownload, dirURL: URL?, fileURL: URL?)] = [:]
        private var pendingCleanupDirs: Set<URL> = []

        init(allowedPort: Int, onToast: @escaping (String) -> Void) {
            self.allowedPort = allowedPort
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

        private func loadBootstrapURL(_ url: URL, into webView: WKWebView) {
            var req = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData, timeoutInterval: 30)
            req.httpShouldHandleCookies = true
            webView.load(req)
        }

        func teardown() {
            retryWorkItem?.cancel()
            retryWorkItem = nil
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
            sheet.completionWithItemsHandler = { [weak self] _, _, _, _ in
                if let self {
                    self.cleanupExportDir(cleanupDir)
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
