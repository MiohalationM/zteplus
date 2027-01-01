import SwiftUI
import ZTEPlusToolCore

struct ContentView: View {
    @ObservedObject var viewModel: CompanionViewModel

    var body: some View {
        ZStack(alignment: .top) {
            Color("BrandBackground")
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if viewModel.isBusy {
                    HStack(spacing: 8) {
                        ProgressView()
                            .controlSize(.small)
                        Text(viewModel.activitySummary.isEmpty
                             ? "正在执行路由器任务，请保持本应用在前台亮屏"
                             : "\(viewModel.activitySummary)（请保持前台亮屏）")
                            .font(.footnote.weight(.medium))
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 8)
                    .background(Color.accentColor.opacity(0.14))
                    .foregroundStyle(.primary)
                }

                contentBody
            }

            if let toast = viewModel.toastMessage {
                Text(toast)
                    .font(.footnote.weight(.medium))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    .shadow(radius: 6, y: 2)
                    .padding(.horizontal, 20)
                    .padding(.top, 12)
                    .transition(.opacity.combined(with: .move(edge: .top)))
            }
        }
        .animation(.easeInOut(duration: 0.2), value: viewModel.isBusy)
        .animation(.easeInOut(duration: 0.2), value: viewModel.toastMessage)
    }

    @ViewBuilder
    private var contentBody: some View {
        switch viewModel.state {
        case .starting:
            VStack(spacing: 14) {
                ProgressView()
                    .controlSize(.large)
                Text("正在启动 \(AppIdentity.displayName)…")
                    .font(.headline)
                Text("本地服务仅监听 127.0.0.1，数据保存在本机应用目录。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)

        case .ready(let url, let allowedPort, let token):
            CompanionWebView(
                url: url,
                allowedPort: allowedPort,
                sessionToken: token,
                resumeSequence: viewModel.resumeSequence,
                onToast: { msg in viewModel.showToast(msg) }
            )
            .frame(maxWidth: .infinity, maxHeight: .infinity)

        case .failed(let message):
            VStack(spacing: 16) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .font(.system(size: 36))
                    .foregroundStyle(.orange)
                Text("工具箱本地服务未能启动")
                    .font(.headline)
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .textSelection(.enabled)
                Button("重试启动") {
                    viewModel.retryStart()
                }
                .buttonStyle(.borderedProminent)
            }
            .padding(24)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }
}
