// Native Messaging Host 清单注册与状态配置弹窗，支持 Chrome、Arc、Edge、Brave 严格 32 位扩展 ID 校验、可选 omm 路径指定与内联反馈。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 面向桌面用户的 Chromium Native Messaging Host 一键注册、卸载与状态排查弹窗。
public struct BrowserCareHostSetupSheet: View {
  @Bindable private var store: PerformanceStore
  private let onClose: () -> Void
  @State private var extensionIDInput: String
  @State private var hostExecutablePathInput: String
  @State private var selectedBrowsers: Set<ChromiumBrowserKind>

  /// 初始化 Native Messaging Host 清单配置弹窗，并预填已有白名单扩展 ID。
  public init(
    store: PerformanceStore,
    initialExtensionID: String? = nil,
    initialHostExecutablePath: String? = nil,
    onClose: @escaping () -> Void
  ) {
    self.store = store
    self.onClose = onClose
    let detectedID =
      initialExtensionID
      ?? store.browserCareOverview.hostInstallations
      .compactMap { $0.allowedExtensionIDs.first }
      .first
      ?? ""
    _extensionIDInput = State(initialValue: detectedID)
    _hostExecutablePathInput = State(initialValue: initialHostExecutablePath ?? "")
    _selectedBrowsers = State(initialValue: Set(ChromiumBrowserKind.allCases))
  }

  private var isExtensionIDValid: Bool {
    store.validateExtensionID(extensionIDInput)
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      headerSection
      inlineFeedbackSection
      extensionIDSection
      hostExecutableSection
      browserSelectionSection
      installStatusList
      unpackedSetupHint
      footerActions
    }
    .padding(20)
    .frame(width: 560)
    .background(Theme.panel)
  }

  private var headerSection: some View {
    HStack(alignment: .top, spacing: 10) {
      Image(systemName: "puzzlepiece.extension.fill")
        .font(.system(size: 22, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
      VStack(alignment: .leading, spacing: 3) {
        Text(L10n.tr("perf.browserCare.host.title"))
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("perf.browserCare.host.subtitle"))
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      Spacer()
      Button(L10n.tr("common.close")) {
        onClose()
      }
      .buttonStyle(MacButtonStyle(.secondary))
    }
  }

  @ViewBuilder
  private var inlineFeedbackSection: some View {
    if let error = store.browserCareError {
      GlassSurfaceCard(padding: 10, cornerRadius: 10, tint: Theme.dangerCoral) {
        HStack(spacing: 8) {
          Image(systemName: "exclamationmark.triangle.fill")
            .foregroundStyle(Theme.dangerCoral)
          Text(error)
            .font(.system(size: 11.5))
            .foregroundStyle(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
          Spacer(minLength: 4)
        }
      }
    } else if let notice = store.browserCareNotice {
      GlassSurfaceCard(padding: 10, cornerRadius: 10, tint: Theme.safeEmerald) {
        HStack(spacing: 8) {
          Image(systemName: "checkmark.circle.fill")
            .foregroundStyle(Theme.safeEmerald)
          Text(notice)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
          Spacer(minLength: 4)
        }
      }
    }
  }

  private var extensionIDSection: some View {
    VStack(alignment: .leading, spacing: 6) {
      HStack {
        Text(L10n.tr("perf.browserCare.host.extensionIDLabel"))
          .font(.system(size: 12, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Spacer()
        if !extensionIDInput.isEmpty {
          StatusBadge(
            isExtensionIDValid
              ? L10n.tr("perf.browserCare.host.validBadge")
              : L10n.tr("perf.browserCare.host.invalidBadge"),
            systemImage: isExtensionIDValid
              ? "checkmark.circle.fill" : "exclamationmark.circle.fill",
            tint: isExtensionIDValid ? Theme.safeEmerald : Theme.dangerCoral
          )
        }
      }

      TextField(
        L10n.tr("perf.browserCare.host.extensionIDPlaceholder"),
        text: $extensionIDInput
      )
      .textFieldStyle(.roundedBorder)
      .font(.system(size: 12.5, design: .monospaced))

      Text(L10n.tr("perf.browserCare.host.extensionIDRule"))
        .font(.system(size: 11))
        .foregroundStyle(
          !extensionIDInput.isEmpty && !isExtensionIDValid ? Theme.dangerCoral : Theme.detail
        )
    }
  }

  private var hostExecutableSection: some View {
    VStack(alignment: .leading, spacing: 5) {
      Text(L10n.tr("perf.browserCare.host.execPathLabel"))
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.ink)
      TextField(
        L10n.tr("perf.browserCare.host.execPathPlaceholder"),
        text: $hostExecutablePathInput
      )
      .textFieldStyle(.roundedBorder)
      .font(.system(size: 12, design: .monospaced))
    }
  }

  private var browserSelectionSection: some View {
    VStack(alignment: .leading, spacing: 6) {
      Text(L10n.tr("perf.browserCare.host.targetBrowsers"))
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.ink)
      HStack(spacing: 14) {
        ForEach(ChromiumBrowserKind.allCases) { browser in
          Toggle(
            browser.displayName,
            isOn: Binding(
              get: { selectedBrowsers.contains(browser) },
              set: { enabled in
                if enabled {
                  selectedBrowsers.insert(browser)
                } else {
                  selectedBrowsers.remove(browser)
                }
              }
            )
          )
          .toggleStyle(.checkbox)
          .controlSize(.small)
        }
      }
    }
  }

  private var installStatusList: some View {
    GlassSurfaceCard(padding: 0, cornerRadius: 12) {
      VStack(spacing: 0) {
        ForEach(Array(store.browserCareOverview.hostInstallations.enumerated()), id: \.element.id) {
          index, entry in
          if index > 0 {
            MacRule()
          }
          HStack(spacing: 10) {
            Image(systemName: entry.browser.systemImage)
              .font(.system(size: 13, weight: .semibold))
              .foregroundStyle(entry.installed ? Theme.safeEmerald : Theme.detail)
              .frame(width: 22)

            VStack(alignment: .leading, spacing: 2) {
              Text(entry.displayName)
                .font(.system(size: 12.5, weight: .semibold))
                .foregroundStyle(Theme.ink)
              TruncatedTooltipText(
                entry.manifestPath,
                font: .system(size: 10.5, design: .monospaced),
                color: Theme.detail,
                truncationMode: .middle
              )
            }

            Spacer(minLength: 8)

            StatusBadge(
              entry.installed
                ? L10n.tr("perf.browserCare.host.statusInstalled")
                : L10n.tr("perf.browserCare.host.statusNotInstalled"),
              tint: entry.installed ? Theme.safeEmerald : Theme.detail
            )
          }
          .padding(.horizontal, 12)
          .padding(.vertical, 8)
        }
      }
    }
  }

  private var unpackedSetupHint: some View {
    GlassSurfaceCard(padding: 10, cornerRadius: 10, tint: Theme.accentBlue) {
      VStack(alignment: .leading, spacing: 4) {
        Text(L10n.tr("perf.browserCare.host.stepsTitle"))
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("perf.browserCare.host.stepsBody"))
          .font(.system(size: 11))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
      .frame(maxWidth: .infinity, alignment: .leading)
    }
  }

  private var footerActions: some View {
    HStack(spacing: 10) {
      Button(L10n.tr("perf.browserCare.host.unregister")) {
        let targets = ChromiumBrowserKind.allCases.filter { selectedBrowsers.contains($0) }
        Task { _ = await store.unregisterBrowserCareHost(browsers: targets) }
      }
      .buttonStyle(MacButtonStyle(.secondary))
      .disabled(selectedBrowsers.isEmpty || store.isRunningBrowserCareAction)

      Spacer()

      Button(L10n.tr("perf.browserCare.host.register")) {
        let targets = ChromiumBrowserKind.allCases.filter { selectedBrowsers.contains($0) }
        let execOverride = hostExecutablePathInput.trimmingCharacters(in: .whitespacesAndNewlines)
        Task {
          _ = await store.registerBrowserCareHost(
            extensionID: extensionIDInput,
            browsers: targets,
            hostExecutablePath: execOverride.isEmpty ? nil : execOverride
          )
        }
      }
      .buttonStyle(MacButtonStyle(.primary))
      .disabled(
        !isExtensionIDValid || selectedBrowsers.isEmpty || store.isRunningBrowserCareAction
      )
    }
  }
}
