import SwiftUI

@main
struct ZTEPlusToolApp: App {
    @StateObject private var viewModel = CompanionViewModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView(viewModel: viewModel)
                .onAppear {
                    viewModel.ensureStarted()
                }
        }
        .onChange(of: scenePhase) { newPhase in
            switch newPhase {
            case .active:
                viewModel.handleScenePhaseChanged(active: true)
            case .background:
                viewModel.handleScenePhaseChanged(active: false)
            default:
                break
            }
        }
    }
}
