import Foundation
import ZTEPlusCore

/// Safe Swift facade over the statically linked Go `zteplus-ios-core` C archive.
final class CoreBridge {
    static let shared = CoreBridge()

    struct RunningServer {
        let url: URL
        let baseURL: URL
        let port: Int
        let token: String
        let workDir: String
    }

    enum BridgeError: LocalizedError {
        case startFailed(String)
        case invalidLoopbackURL(String)

        var errorDescription: String? {
            switch self {
            case .startFailed(let message):
                return message.isEmpty ? "无法启动本地工具箱服务" : message
            case .invalidLoopbackURL(let raw):
                return "本地服务地址异常（\(raw)）"
            }
        }
    }

    private let lock = NSLock()
    private var activityHandler: ((Bool, String) -> Void)?

    private init() {}

    func setActivityHandler(_ handler: ((Bool, String) -> Void)?) {
        lock.lock()
        activityHandler = handler
        lock.unlock()

        if handler != nil {
            zteplus_ios_set_activity_callback(zteplusIOSActivityTrampoline)
        } else {
            zteplus_ios_set_activity_callback(nil)
        }
    }

    fileprivate func dispatchActivity(busy: Bool, summary: String) {
        lock.lock()
        let handler = activityHandler
        lock.unlock()
        guard let handler else { return }
        DispatchQueue.main.async {
            handler(busy, summary)
        }
    }

    func start(workDir: String, profileDir: String, version: String) throws -> RunningServer {
        var rawErr: UnsafeMutablePointer<CChar>?
        let ok = workDir.withCString { workPtr in
            profileDir.withCString { profPtr in
                version.withCString { verPtr in
                    zteplus_ios_start(workPtr, profPtr, verPtr, &rawErr)
                }
            }
        }
        if ok == 0 {
            let message: String
            if let rawErr {
                message = String(cString: rawErr)
                zteplus_ios_free_string(rawErr)
            } else {
                message = "本地服务启动失败"
            }
            throw BridgeError.startFailed(message)
        }

        let urlStr = takeString(zteplus_ios_url())
        let baseStr = takeString(zteplus_ios_base_url())
        let token = takeString(zteplus_ios_token())
        let effectiveWorkDir = takeString(zteplus_ios_work_dir())

        guard let url = URL(string: urlStr),
              let baseURL = URL(string: baseStr),
              let port = baseURL.port,
              baseURL.host?.lowercased() == "127.0.0.1",
              port > 0 else {
            throw BridgeError.invalidLoopbackURL(baseStr)
        }

        return RunningServer(
            url: url,
            baseURL: baseURL,
            port: port,
            token: token,
            workDir: effectiveWorkDir
        )
    }

    func currentURLString() -> String {
        takeString(zteplus_ios_url())
    }

    func isAlive() -> Bool {
        zteplus_ios_is_alive() != 0
    }

    func isBusy() -> Bool {
        zteplus_ios_is_busy() != 0
    }

    func stop() {
        zteplus_ios_stop()
    }

    private func takeString(_ ptr: UnsafeMutablePointer<CChar>?) -> String {
        guard let ptr else { return "" }
        defer { zteplus_ios_free_string(ptr) }
        return String(cString: ptr)
    }
}

private let zteplusIOSActivityTrampoline: @convention(c) (Int32, UnsafePointer<CChar>?) -> Void = { busy, summaryPtr in
    let summary = summaryPtr.map { String(cString: $0) } ?? ""
    CoreBridge.shared.dispatchActivity(busy: busy != 0, summary: summary)
}
