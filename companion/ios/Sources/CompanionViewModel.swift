import Foundation
import UIKit
import ZTEPlusToolCore

@MainActor
final class CompanionViewModel: ObservableObject {
    enum State: Equatable {
        case starting
        case ready(url: URL, allowedPort: Int, token: String)
        case failed(String)
    }

    @Published private(set) var state: State = .starting
    @Published private(set) var isBusy: Bool = false
    @Published private(set) var activitySummary: String = ""
    @Published private(set) var resumeSequence: Int = 0
    @Published var toastMessage: String?

    private var startTask: Task<Void, Never>?
    private var backgroundTaskID: UIBackgroundTaskIdentifier = .invalid
    private var toastDismissTask: Task<Void, Never>?

    init() {
        Self.cleanupStaleExports()
        CoreBridge.shared.setActivityHandler { [weak self] busy, summary in
            Task { @MainActor [weak self] in
                self?.handleActivity(busy: busy, summary: summary)
            }
        }
    }

    deinit {
        CoreBridge.shared.setActivityHandler(nil)
    }

    func ensureStarted() {
        if case .ready = state, CoreBridge.shared.isAlive(), !CoreBridge.shared.currentURLString().isEmpty {
            return
        }
        startServer()
    }

    func retryStart() {
        startServer()
    }

    func handleScenePhaseChanged(active: Bool) {
        if active {
            let alive = CoreBridge.shared.isAlive() && !CoreBridge.shared.currentURLString().isEmpty
            if !alive {
                handleActivity(busy: false, summary: "")
                startServer()
                return
            }
            let liveBusy = CoreBridge.shared.isBusy()
            if liveBusy != isBusy {
                handleActivity(busy: liveBusy, summary: liveBusy ? activitySummary : "")
            } else {
                UIApplication.shared.isIdleTimerDisabled = liveBusy
            }
            if !liveBusy {
                resumeSequence &+= 1
            }
        } else if isBusy {
            beginBackgroundGraceTask()
        }
    }

    func showToast(_ message: String) {
        toastDismissTask?.cancel()
        toastMessage = message
        toastDismissTask = Task { [weak self] in
            try? await Task.sleep(nanoseconds: 4_000_000_000)
            guard !Task.isCancelled else { return }
            self?.toastMessage = nil
        }
    }

    private func startServer() {
        startTask?.cancel()
        state = .starting
        let version = AppIdentity.marketingVersion()

        startTask = Task.detached(priority: .userInitiated) { [weak self] in
            do {
                let (workDir, profileDir) = try Self.prepareStorageDirectories()
                let running = try CoreBridge.shared.start(
                    workDir: workDir.path,
                    profileDir: profileDir.path,
                    version: version
                )
                await MainActor.run {
                    guard let self else { return }
                    self.state = .ready(url: running.url, allowedPort: running.port, token: running.token)
                    self.startTask = nil
                }
            } catch {
                await MainActor.run {
                    guard let self else { return }
                    self.state = .failed(error.localizedDescription)
                    self.startTask = nil
                }
            }
        }
    }

    private func handleActivity(busy: Bool, summary: String) {
        isBusy = busy
        activitySummary = busy ? summary : ""
        UIApplication.shared.isIdleTimerDisabled = busy
        if busy {
            beginBackgroundGraceTask()
        } else {
            endBackgroundGraceTask()
        }
    }

    private func beginBackgroundGraceTask() {
        guard backgroundTaskID == .invalid else { return }
        // End synchronously inside UIKit's expiration callback so iOS never
        // terminates the process due to delayed async task scheduling.
        var taskID: UIBackgroundTaskIdentifier = .invalid
        taskID = UIApplication.shared.beginBackgroundTask(withName: "ZTEPlusRouterOperation") { [weak self] in
            if taskID != .invalid {
                UIApplication.shared.endBackgroundTask(taskID)
                taskID = .invalid
            }
            if Thread.isMainThread {
                MainActor.assumeIsolated {
                    self?.backgroundTaskID = .invalid
                }
            } else {
                Task { @MainActor [weak self] in
                    self?.backgroundTaskID = .invalid
                }
            }
        }
        backgroundTaskID = taskID
    }

    private func endBackgroundGraceTask() {
        guard backgroundTaskID != .invalid else { return }
        let id = backgroundTaskID
        backgroundTaskID = .invalid
        UIApplication.shared.endBackgroundTask(id)
    }

    private nonisolated static func prepareStorageDirectories() throws -> (workDir: URL, profileDir: URL) {
        let fm = FileManager.default
        let appSupport = try fm.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        )
        var workDir = appSupport.appendingPathComponent(AppIdentity.workDirName, isDirectory: true)
        var profileDir = appSupport.appendingPathComponent(AppIdentity.profileDirName, isDirectory: true)
        let attrs: [FileAttributeKey: Any] = [
            .protectionKey: FileProtectionType.completeUntilFirstUserAuthentication,
        ]
        try fm.createDirectory(at: workDir, withIntermediateDirectories: true, attributes: attrs)
        try fm.createDirectory(at: profileDir, withIntermediateDirectories: true, attributes: attrs)

        // Exclude BOTH workDir (SSH private keys & router config.bin cold backups)
        // and profileDir (encrypted credentials) from iCloud backups and verify.
        try excludeFromBackup(&workDir)
        try excludeFromBackup(&profileDir)

        return (workDir, profileDir)
    }

    private nonisolated static func excludeFromBackup(_ url: inout URL) throws {
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try url.setResourceValues(values)
        let verified = try url.resourceValues(forKeys: [.isExcludedFromBackupKey])
        guard verified.isExcludedFromBackup == true else {
            throw NSError(
                domain: AppIdentity.bundleIdentifier,
                code: 1001,
                userInfo: [NSLocalizedDescriptionKey: "无法将本机备份目录设置为不参与 iCloud 云备份，为保护私钥与路由器配置已中止启动"]
            )
        }
    }

    private nonisolated static func cleanupStaleExports() {
        let exportRoot = FileManager.default.temporaryDirectory
            .appendingPathComponent("zteplus-exports", isDirectory: true)
        try? FileManager.default.removeItem(at: exportRoot)
    }
}
