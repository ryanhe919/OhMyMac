import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

public struct CoreDiagnosticsView: View {
  let engine: any OhMyMacEngineProtocol
  @Binding var health: CoreHealthInfo
  @Environment(\.macLayout) private var layout
  @State private var isRefreshing = false

  public init(engine: any OhMyMacEngineProtocol, health: Binding<CoreHealthInfo>) {
    self.engine = engine
    self._health = health
  }

  public var body: some View {
    VStack(spacing: 0) {
      MacToolbar("内核诊断") {
        Spacer()
        Button {
          isRefreshing = true
          health = engine.health()
          Task {
            try? await Task.sleep(for: .milliseconds(300))
            isRefreshing = false
          }
        } label: {
          HStack(spacing: 6) {
            if isRefreshing {
              ProgressView().controlSize(.small)
            } else {
              Image(systemName: "arrow.clockwise")
            }
            Text("刷新心跳")
          }
        }
        .buttonStyle(MacButtonStyle())
        .disabled(isRefreshing)
        .help("重新读取内核运行时长和软件源")
      }
      OhMyMacScrollView {
        VStack(spacing: 0) {
          MacArtwork.processor.view(layout.short ? 66 : 86)
          Text("Rust Core \(health.engineVersion)")
            .font(.system(size: 21, weight: .semibold))
            .lineLimit(1).truncationMode(.middle).help(health.engineVersion)
            .padding(.top, 12)
          Label("UniFFI 连接正常", systemImage: "checkmark.circle")
            .foregroundStyle(Theme.safeEmerald)
            .padding(.top, 8)
          MacSectionTitle("运行环境")
            .frame(maxWidth: .infinity, minHeight: 32, alignment: .leading)
            .padding(.top, layout.short ? 15 : 25)
            .padding(.bottom, 7)
          MacGroup {
            MacInfoRow("宿主架构", health.hostArch, technical: true)
            MacRule()
            MacInfoRow("构建目标", health.rustTarget, technical: true)
            MacRule()
            MacInfoRow("桥接方式", "Mozilla UniFFI", technical: true)
            MacRule()
            MacInfoRow("桥接框架", "OhMyMacCoreFFI.xcframework", technical: true)
            MacRule()
            MacInfoRow("运行时长", "\(health.uptimeMs.formatted()) ms", technical: true)
          }
          HStack(spacing: 8) {
            MacSectionTitle("已注册软件源")
            Text(health.registeredProviders.count.formatted())
              .font(.system(size: 12)).foregroundStyle(Theme.detail)
            Spacer()
          }
          .frame(height: 32)
          .padding(.top, 18).padding(.bottom, 7)
          MacGroup {
            if health.registeredProviders.isEmpty {
              Label("当前没有注册的软件源。", systemImage: "info.circle")
                .foregroundStyle(Theme.detail)
                .frame(maxWidth: .infinity, minHeight: 52, alignment: .leading)
            }
            ForEach(health.registeredProviders, id: \.self) { provider in
              if provider != health.registeredProviders.first { MacRule() }
              providerRow(provider)
            }
          }
        }
        .macPageContent()
      }
    }
  }

  private func providerRow(_ id: String) -> some View {
    let display: (String, String) =
      switch id {
      case "app_bundle": ("square.grid.2x2", "应用程序")
      case "homebrew": ("shippingbox", "Homebrew")
      default: ("puzzlepiece.extension", "扩展软件源")
      }
    return HStack(spacing: 11) {
      Image(systemName: display.0).foregroundStyle(Theme.accentBlue).font(.system(size: 16))
      Text(display.1).fontWeight(.medium)
      Spacer()
      Text(id).font(.system(size: 12, design: .monospaced))
        .foregroundStyle(Theme.detail).textSelection(.enabled)
        .lineLimit(2).truncationMode(.middle).help(id)
    }
    .frame(minHeight: layout.short ? 45 : 52)
  }
}

public struct MacSettingsView: View {
  @Environment(\.dismissWindow) private var dismissWindow
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @State private var titlebarInset: CGFloat = 0
  @State private var updateManager: AppUpdateManager
  @State private var fdaStatus: FullDiskAccessStatus
  @State private var isRefreshingFDA = false
  @State private var isShowingFDAGuide = false
  private let health: CoreHealthInfo?
  private let hasActiveOperations: @MainActor () -> Bool
  private let onOpenUpdateSheet: (() -> Void)?

  @State private var tokenDraft = ""
  @State private var tokenFeedback: String?
  @State private var tokenFeedbackIsError = false

  public init(
    updateManager: AppUpdateManager? = nil,
    health: CoreHealthInfo? = nil,
    initialFDAStatus: FullDiskAccessStatus? = nil,
    hasActiveOperations: @escaping @MainActor () -> Bool = { false },
    onOpenUpdateSheet: (() -> Void)? = nil
  ) {
    _updateManager = State(initialValue: updateManager ?? AppUpdateManager.makePreview())
    _fdaStatus = State(initialValue: initialFDAStatus ?? MacOSHostServices.fullDiskAccessStatus())
    self.health = health
    self.hasActiveOperations = hasActiveOperations
    self.onOpenUpdateSheet = onOpenUpdateSheet
  }

  public var body: some View {
    VStack(spacing: 0) {
      Text("设置").font(.system(size: 13, weight: .semibold))
        .frame(maxWidth: .infinity).frame(height: 49)
        .overlay(alignment: .trailing) {
          MacIconButton("关闭设置", symbol: "xmark", style: .close) { dismissWindow() }
            .keyboardShortcut(.cancelAction)
        }

      OhMyMacScrollView {
        VStack(spacing: 14) {
          HStack(spacing: 14) {
            MacArtwork.mark.view(52)
            VStack(alignment: .leading, spacing: 3) {
              HStack(spacing: 8) {
                Text("OhMyMac")
                  .font(.system(size: 19, weight: .semibold))
                  .tracking(-0.4)
                Text("v\(updateManager.currentVersion.description)")
                  .font(.system(size: 11.5, weight: .medium, design: .monospaced))
                  .foregroundStyle(Theme.detail)
                  .padding(.horizontal, 7)
                  .padding(.vertical, 2)
                  .background(Theme.line, in: Capsule())
              }
              Text("Build \(updateManager.buildNumber) · \(updateManager.repository)")
                .font(.system(size: 11.5))
                .foregroundStyle(Theme.detail)
                .lineLimit(1)
                .truncationMode(.middle)
            }
            Spacer()
          }
          .padding(.top, 4)

          updateSection
          permissionSection
          tokenSection
          aboutSection
        }
        .padding(.bottom, 18)
      }
    }
    .foregroundStyle(Theme.ink)
    .font(.system(size: 13))
    .padding(.horizontal, 22)
    .frame(minWidth: 460)
    .background(Theme.panel)
    .ignoresSafeArea(.container, edges: .top)
    .frame(minHeight: 352 - titlebarInset)
    .onGeometryChange(for: CGFloat.self) {
      $0.safeAreaInsets.top
    } action: {
      titlebarInset = $0
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    { _ in
      fdaStatus = MacOSHostServices.fullDiskAccessStatus()
    }
    .sheet(
      isPresented: $isShowingFDAGuide,
      onDismiss: {
        fdaStatus = MacOSHostServices.fullDiskAccessStatus()
      },
      content: {
        FullDiskAccessGuideView(
          initialStatus: fdaStatus,
          hasActiveOperations: hasActiveOperations(),
          onRefreshStatus: {
            let current = MacOSHostServices.fullDiskAccessStatus()
            fdaStatus = current
            return current
          },
          onClose: { isShowingFDAGuide = false }
        )
      }
    )
  }

  private var permissionSection: some View {
    let granted = fdaStatus.isGranted
    return VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle("系统权限")
        Spacer()
        Label(
          granted ? "已授权" : "未授权",
          systemImage: granted ? "checkmark.circle" : "info.circle"
        )
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(granted ? Theme.safeEmerald : Theme.brewAmber)
      }

      MacGroup {
        VStack(alignment: .leading, spacing: 10) {
          HStack(spacing: 12) {
            MacArtwork.crystal.view(40)
            VStack(alignment: .leading, spacing: 3) {
              Text("完全磁盘访问权限")
                .fontWeight(.medium)
              Text(
                granted
                  ? "已获得受保护目录与系统级 TCC 隐私数据库的完整读取权限。"
                  : "授权后可完整扫描受保护的应用容器与缓存，并读取系统级隐私权限 (TCC)。"
              )
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
              .fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
          }

          HStack(spacing: 8) {
            Button {
              refreshFDAStatus()
            } label: {
              HStack(spacing: 4) {
                Image(systemName: "arrow.clockwise")
                  .symbolEffect(.rotate, isActive: isRefreshingFDA && !reduceMotion)
                Text("刷新状态")
              }
            }
            .buttonStyle(MacButtonStyle(.link))
            .disabled(isRefreshingFDA)

            Spacer(minLength: 8)

            Button {
              isShowingFDAGuide = true
            } label: {
              Label(granted ? "权限说明" : "图文说明", systemImage: "book")
            }
            .buttonStyle(MacButtonStyle(.secondary))

            if !granted {
              Button("分步引导") {
                FullDiskAccessCoachController.shared.start(
                  canRelaunch: { !hasActiveOperations() },
                  onStatusChanged: { fdaStatus = $0 }
                )
              }
              .buttonStyle(MacButtonStyle(.primary))
              .help("打开系统设置，并在旁边显示分步指引")
            }
          }
        }
        .padding(.vertical, 10)
      }
    }
  }

  private func refreshFDAStatus() {
    isRefreshingFDA = true
    fdaStatus = MacOSHostServices.fullDiskAccessStatus()
    Task {
      try? await Task.sleep(for: .milliseconds(300))
      isRefreshingFDA = false
    }
  }

  private var updateSection: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle("软件更新")
        Spacer()
        updateStatusBadge
      }

      MacGroup {
        HStack(spacing: 12) {
          VStack(alignment: .leading, spacing: 2) {
            Text("自动定时检查更新").fontWeight(.medium)
            Text("按设定的频率在后台向 GitHub Releases 检查新版本")
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
          }
          Spacer(minLength: 8)
          Toggle("自动定时检查更新", isOn: $updateManager.automaticallyChecksForUpdates)
            .labelsHidden()
            .toggleStyle(.switch)
        }
        .padding(.vertical, 10)

        MacRule()

        HStack(spacing: 12) {
          Text("检查频率")
            .foregroundStyle(updateManager.automaticallyChecksForUpdates ? Theme.ink : Theme.detail)
          Spacer(minLength: 8)
          Picker("检查频率", selection: $updateManager.checkInterval) {
            ForEach(UpdateCheckInterval.allCases) { interval in
              Text(interval.displayName).tag(interval)
            }
          }
          .labelsHidden()
          .pickerStyle(.menu)
          .frame(width: 140)
          .disabled(!updateManager.automaticallyChecksForUpdates)
        }
        .padding(.vertical, 8)

        MacRule()

        HStack(spacing: 12) {
          VStack(alignment: .leading, spacing: 2) {
            Text("接收预发布版本 (Pre-release)").fontWeight(.medium)
            Text("包含 beta / rc 等测试标签")
              .font(.system(size: 11))
              .foregroundStyle(Theme.detail)
          }
          Spacer(minLength: 8)
          Toggle("接收预发布版本", isOn: $updateManager.includePrereleases)
            .labelsHidden()
            .toggleStyle(.switch)
        }
        .padding(.vertical, 10)

        MacRule()

        HStack(spacing: 8) {
          VStack(alignment: .leading, spacing: 2) {
            Text(lastCheckedSummary)
              .font(.system(size: 11.5))
              .foregroundStyle(Theme.detail)
              .lineLimit(2)
            if let skipped = updateManager.skippedVersion {
              HStack(spacing: 6) {
                Text("已跳过 v\(skipped)")
                  .font(.system(size: 11))
                  .foregroundStyle(Theme.detail)
                Button("重置") { updateManager.clearSkippedVersion() }
                  .buttonStyle(.plain)
                  .font(.system(size: 11, weight: .medium))
                  .foregroundStyle(Theme.accentBlue)
              }
            }
          }
          Spacer(minLength: 8)

          if updateManager.availableRelease != nil, let onOpenUpdateSheet {
            Button("查看更新") { onOpenUpdateSheet() }
              .buttonStyle(MacButtonStyle(.primary))
          }

          Button {
            Task {
              await updateManager.checkForUpdates(userInitiated: true)
              if updateManager.availableRelease != nil {
                onOpenUpdateSheet?()
              }
            }
          } label: {
            HStack(spacing: 5) {
              if updateManager.isChecking {
                ProgressView().controlSize(.small)
              } else {
                Image(systemName: "arrow.clockwise")
              }
              Text(updateManager.isChecking ? "检查中" : "立即检查")
            }
          }
          .buttonStyle(MacButtonStyle(.secondary))
          .disabled(updateManager.isChecking || updateManager.isDownloadingOrVerifying)
        }
        .padding(.vertical, 10)
      }
    }
  }

  private var tokenSection: some View {
    VStack(alignment: .leading, spacing: 7) {
      HStack {
        MacSectionTitle("私有仓库访问凭证（可选）")
        Spacer()
        Text(updateManager.hasSavedGitHubToken ? "已存入钥匙串" : "未配置")
          .font(.system(size: 11, weight: .medium))
          .foregroundStyle(updateManager.hasSavedGitHubToken ? Theme.safeEmerald : Theme.detail)
      }

      MacGroup {
        VStack(alignment: .leading, spacing: 9) {
          Text("仓库公开时无需配置；若仓库为私有，可填入仅具 Contents: Read 权限的 GitHub Token（加密存入 macOS 钥匙串）。")
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.detail)
            .fixedSize(horizontal: false, vertical: true)

          if updateManager.hasSavedGitHubToken {
            HStack {
              Text("已配置只读访问凭证")
                .font(.system(size: 12))
                .foregroundStyle(Theme.safeEmerald)
              Spacer()
              Button("清除凭证") {
                do {
                  try updateManager.clearGitHubToken()
                  tokenFeedback = "已从钥匙串清除凭证。"
                  tokenFeedbackIsError = false
                } catch {
                  tokenFeedback = error.localizedDescription
                  tokenFeedbackIsError = true
                }
              }
              .buttonStyle(MacButtonStyle(.destructive))
            }
          } else {
            HStack(spacing: 8) {
              SecureField("粘贴只读 GitHub Token (ghp_... / github_pat_...)", text: $tokenDraft)
                .textFieldStyle(.plain)
                .font(.system(size: 12, design: .monospaced))
                .padding(.horizontal, 10)
                .frame(height: 30)
                .background(Theme.field, in: RoundedRectangle(cornerRadius: 8, style: .continuous))

              Button("保存") {
                do {
                  try updateManager.saveGitHubToken(tokenDraft)
                  tokenDraft = ""
                  tokenFeedback = "已安全保存至 macOS 钥匙串。"
                  tokenFeedbackIsError = false
                } catch {
                  tokenFeedback = error.localizedDescription
                  tokenFeedbackIsError = true
                }
              }
              .buttonStyle(MacButtonStyle(.secondary))
              .disabled(tokenDraft.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            }
          }

          if let tokenFeedback {
            Text(tokenFeedback)
              .font(.system(size: 11))
              .foregroundStyle(tokenFeedbackIsError ? Theme.dangerCoral : Theme.safeEmerald)
          }
        }
        .padding(.vertical, 10)
      }
    }
  }

  private var aboutSection: some View {
    VStack(alignment: .leading, spacing: 7) {
      MacSectionTitle("关于")
      MacGroup {
        MacInfoRow("技术架构", "SwiftUI · Swift 6 · Rust (UniFFI)")
        MacRule()
        if let health {
          MacInfoRow("Rust 内核", "v\(health.engineVersion) (\(health.rustTarget))", technical: true)
          MacRule()
        }
        MacInfoRow("分发方式", "非沙盒独立分发 (.dmg)")
        MacRule()
        MacInfoRow("芯片平台", "Apple Silicon (arm64)")
      }
    }
  }

  @ViewBuilder
  private var updateStatusBadge: some View {
    switch updateManager.status {
    case .idle:
      EmptyView()
    case .checking:
      Text("检查中…").font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.accentBlue)
    case .upToDate:
      Text("已是最新").font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.safeEmerald)
    case .updateAvailable(let release):
      Text("可更新 v\(release.version.description)")
        .font(.system(size: 11, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
    case .downloading(_, let progress, _, _):
      Text("下载中 \(Int((progress * 100).rounded()))%")
        .font(.system(size: 11, weight: .medium))
        .foregroundStyle(Theme.accentBlue)
    case .verifying:
      Text("校验中…").font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.accentBlue)
    case .readyToInstall:
      Text("安装包就绪").font(.system(size: 11, weight: .semibold)).foregroundStyle(Theme.safeEmerald)
    case .failed:
      Text("检查失败").font(.system(size: 11, weight: .medium)).foregroundStyle(Theme.dangerCoral)
    }
  }

  private var lastCheckedSummary: String {
    if case .failed(let message) = updateManager.status {
      return message
    }
    guard let lastCheckedAt = updateManager.lastCheckedAt else {
      return "尚未检查过更新"
    }
    let formatter = DateFormatter()
    formatter.dateFormat = "yyyy-MM-dd HH:mm"
    return "上次检查：\(formatter.string(from: lastCheckedAt))"
  }
}
