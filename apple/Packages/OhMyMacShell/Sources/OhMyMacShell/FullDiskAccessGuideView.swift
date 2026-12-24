// 完全磁盘访问权限图文引导视图及相关辅助控件。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示完全磁盘访问权限四步图文授权流程的弹窗视图。
public struct FullDiskAccessGuideView: View {
  @State private var status: FullDiskAccessStatus
  @State private var hasOpenedSettings: Bool
  @State private var isChecking = false
  @State private var lastChecked: Date?
  private let hasActiveOperations: Bool
  private let onRefreshStatus: () -> FullDiskAccessStatus
  private let onClose: (() -> Void)?
  @Environment(\.dismiss) private var dismiss

  /// 初始化完全磁盘访问权限图文引导视图。
  public init(
    initialStatus: FullDiskAccessStatus? = nil,
    initialHasOpenedSettings: Bool = false,
    hasActiveOperations: Bool = false,
    onRefreshStatus: @escaping () -> FullDiskAccessStatus = {
      MacOSHostServices.fullDiskAccessStatus()
    },
    onClose: (() -> Void)? = nil
  ) {
    _status = State(initialValue: initialStatus ?? onRefreshStatus())
    _hasOpenedSettings = State(initialValue: initialHasOpenedSettings)
    self.hasActiveOperations = hasActiveOperations
    self.onRefreshStatus = onRefreshStatus
    self.onClose = onClose
  }

  public var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      HStack(spacing: 14) {
        MacArtwork.crystal.view(52)
        VStack(alignment: .leading, spacing: 5) {
          Text(L10n.tr("fda.title")).font(.system(size: 19, weight: .semibold))
          Text(L10n.tr("fda.guide.subtitle")).foregroundStyle(Theme.detail)
        }
      }
      .padding(.bottom, 12)

      step(1) {
        HStack {
          description(L10n.tr("fda.guide.step1Title"), L10n.tr("fda.guide.step1Desc"))
          Spacer()
          Button {
            hasOpenedSettings = true
            MacOSHostServices.openFullDiskAccessSettings()
          } label: {
            HStack(spacing: 6) {
              Text(
                hasOpenedSettings
                  ? L10n.tr("fda.guide.reopenSettings") : L10n.tr("fda.guide.openSettings")
              )
              Image(systemName: "arrow.up.right.square")
            }
          }
          .buttonStyle(MacButtonStyle(.primary))
        }
      }
      MacRule()
      step(2) {
        VStack(alignment: .leading, spacing: 10) {
          MacSectionTitle(L10n.tr("fda.guide.step2Title"))
          HStack(spacing: 20) {
            VStack(alignment: .leading, spacing: 9) {
              HStack(spacing: 10) {
                MacArtwork.mark.view(26)
                Text(status.appDisplayName).lineLimit(1)
                Spacer()
                AccessSwitchIllustration()
              }
              .padding(10)
              .background(Theme.paper, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
              HStack(spacing: 16) {
                Image(systemName: "plus")
                Image(systemName: "minus")
              }
              .foregroundStyle(Theme.detail)
              .padding(.leading, 7)
              .accessibilityHidden(true)
            }
            .padding(8).frame(width: 227, height: 94)
            .background(Theme.field, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
            .contentShape(Rectangle())
            .onDrag { NSItemProvider(object: status.appBundleURL as NSURL) }
            .help(L10n.tr("fda.guide.dragTooltip"))
            VStack(alignment: .leading, spacing: 5) {
              Text(L10n.tr("fda.guide.step2Desc"))
                .foregroundStyle(Theme.detail)
                .lineSpacing(3).fixedSize(horizontal: false, vertical: true)
              Text(status.appPath)
                .font(.system(size: 12, design: .monospaced))
                .lineLimit(1).truncationMode(.middle)
                .textSelection(.enabled).help(status.appPath)
              AccessPathActions(status: status)
                .padding(.top, 3)
            }
          }
        }
      }
      MacRule()
      step(3) {
        HStack {
          description(L10n.tr("fda.guide.step3Title"), L10n.tr("fda.guide.step3Desc"))
          Spacer()
          if hasOpenedSettings && !status.isGranted {
            Button(L10n.tr("fda.guide.relaunch")) { MacOSHostServices.relaunchCurrentApp() }
              .buttonStyle(MacButtonStyle())
              .disabled(status.appBundleURL.pathExtension != "app" || hasActiveOperations)
              .help(
                hasActiveOperations
                  ? L10n.tr("fda.guide.relaunchBusyTooltip") : L10n.tr("fda.guide.relaunchTooltip"))
          }
        }
      }
      MacRule()
      step(4) {
        HStack {
          description(L10n.tr("fda.guide.step4Title"), L10n.tr("fda.guide.step4Desc"))
          Spacer()
          Button(isChecking ? L10n.tr("fda.guide.checking") : L10n.tr("fda.guide.recheck")) {
            isChecking = true
            refresh()
            Task {
              try? await Task.sleep(for: .milliseconds(260))
              isChecking = false
            }
          }
          .buttonStyle(MacButtonStyle())
          .disabled(isChecking)
        }
      }
      Spacer(minLength: 3)
      MacRule()
      HStack {
        Label(
          status.isGranted
            ? L10n.tr("fda.granted") : L10n.tr("fda.notGranted"),
          systemImage: status.isGranted ? "checkmark.circle" : "info.circle"
        )
        .foregroundStyle(status.isGranted ? Theme.safeEmerald : Theme.brewAmber)
        if let lastChecked {
          Text(
            L10n.tr("fda.guide.lastChecked", lastChecked.formatted(date: .omitted, time: .standard))
          )
          .font(.system(size: 12)).foregroundStyle(Theme.detail)
        }
        Spacer()
        Button(
          status.isGranted ? L10n.tr("common.done") : L10n.tr("fda.guide.later"), action: close
        )
        .buttonStyle(MacButtonStyle()).keyboardShortcut(.cancelAction)
      }
      .padding(.top, 15)
    }
    .padding(.top, 24).padding(.bottom, 20).padding(.horizontal, 26)
    .frame(width: 660, height: 558)
    .macSheetSurface()
    .overlay(alignment: .topTrailing) {
      MacIconButton(
        L10n.tr("fda.guide.closeTooltip"), symbol: "xmark", style: .close, action: close
      )
      .padding(14)
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    { _ in refresh() }
  }

  /// 渲染带步骤编号的引导条目容器。
  private func step<Content: View>(_ number: Int, @ViewBuilder content: () -> Content) -> some View
  {
    HStack(alignment: .top, spacing: 13) {
      Text(number.formatted())
        .font(.system(size: 13, weight: .semibold))
        .foregroundStyle(Theme.accentBlue)
        .frame(width: 23, height: 23)
        .background(Theme.selection, in: Circle())
      content()
    }
    .frame(minHeight: number == 2 ? 163 : 77, alignment: .leading)
  }

  /// 渲染单个步骤的标题与说明文本。
  private func description(_ title: String, _ note: String) -> some View {
    VStack(alignment: .leading, spacing: 6) {
      MacSectionTitle(title)
      Text(note).foregroundStyle(Theme.detail)
    }
  }

  /// 重新检测完全磁盘访问权限状态并记录检查时间。
  private func refresh() {
    status = onRefreshStatus()
    lastChecked = Date()
  }

  /// 关闭当前权限引导视图。
  private func close() {
    if let onClose { onClose() } else { dismiss() }
  }
}

/// 提供应用路径复制与访达定位操作栏视图。
struct AccessPathActions: View {
  let status: FullDiskAccessStatus
  @State private var copied = false

  var body: some View {
    MacControlGroup(spacing: 6) {
      HStack(spacing: 8) {
        Button {
          MacOSHostServices.copyCurrentAppPathToClipboard()
          copied = true
        } label: {
          Label(
            copied ? L10n.tr("common.copied") : L10n.tr("common.copyPath"),
            systemImage: copied ? "checkmark" : "doc.on.doc"
          )
        }
        .help(status.appPath)
        Button {
          MacOSHostServices.revealCurrentAppInFinder()
        } label: {
          Label(L10n.tr("common.showInFinder"), systemImage: "folder")
        }
      }
      .buttonStyle(MacButtonStyle(.link))
    }
    .task(id: copied) {
      guard copied else { return }
      try? await Task.sleep(for: .seconds(2))
      if !Task.isCancelled { copied = false }
    }
  }
}

/// 展示系统权限开关样式的示意视图。
struct AccessSwitchIllustration: View {
  var body: some View {
    Toggle(L10n.tr("fda.switchLabel"), isOn: .constant(true))
      .toggleStyle(.switch)
      .labelsHidden()
      .controlSize(.small)
      .tint(OhMyMacTheme.primaryButton)
      .allowsHitTesting(false)
      .accessibilityElement(children: .ignore)
      .accessibilityLabel(L10n.tr("fda.switchLabel"))
  }
}
