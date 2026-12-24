// 视觉回归与稳定性测试套件定义及离屏窗口渲染辅助方法。

import AppKit
import Foundation
import OhMyMacCore
import OhMyMacShell
import OhMyMacUI
import SwiftUI
import Testing

/// 主界面视觉回归、布局稳定性与核心交互工作流验证套件。
@MainActor
@Suite("OhMyMac Visual & Stability Verification", .serialized)
struct OhMyMacVisualTests {
  static var outputDirectory: URL {
    if let env = ProcessInfo.processInfo.environment["OHMYMAC_VISUAL_OUT"], !env.isEmpty {
      return URL(fileURLWithPath: env, isDirectory: true)
    }
    let thisFile = URL(fileURLWithPath: #filePath)
    let repoRoot =
      thisFile
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
      .deletingLastPathComponent()
    return repoRoot.appendingPathComponent("build/visual-tests", isDirectory: true)
  }

  /// 构建模拟系统设置窗口与悬浮权限向导的组合预览视图。
  func coachCompositePreview(
    status: FullDiskAccessStatus,
    step: FDACoachStep,
    dark: Bool
  ) -> some View {
    let session = FDACoachSession(
      fdaStatus: status,
      requiresManualDrillDown: true,
      initialStep: step,
      showSpotlightOverlay: true,
      dockEdge: .trailingOfTarget,
      isSystemSettingsVisible: true
    )

    return ZStack {
      LinearGradient(
        colors: dark
          ? [Color(red: 0.05, green: 0.07, blue: 0.11), Color(red: 0.09, green: 0.11, blue: 0.17)]
          : [Color(red: 0.85, green: 0.89, blue: 0.96), Color(red: 0.91, green: 0.93, blue: 0.98)],
        startPoint: .topLeading,
        endPoint: .bottomTrailing
      )

      HStack(alignment: .top, spacing: 14) {
        ZStack {
          mockMacOSSystemSettingsWindow(
            dark: dark,
            isTopLevelPrivacyList: step == .openFullDiskAccessPane,
            toggledOn: step == .granted || step == .relaunch
          )
          .frame(width: 676, height: 510)

          SystemSettingsSpotlightOverlayView(session: session, glowPadding: 16)
            .frame(width: 708, height: 542)
        }

        FullDiskAccessCoachCardView(session: session)
          .frame(width: 356)
          .padding(.top, 16)
      }
      .padding(20)
    }
  }

  /// 构建用于离屏截图测试的模拟系统设置窗口视图。
  private func mockMacOSSystemSettingsWindow(
    dark: Bool,
    isTopLevelPrivacyList: Bool,
    toggledOn: Bool
  ) -> some View {
    let bg =
      dark ? Color(red: 0.13, green: 0.14, blue: 0.16) : Color(red: 0.96, green: 0.96, blue: 0.97)
    let sidebarBg =
      dark ? Color(red: 0.16, green: 0.17, blue: 0.19) : Color(red: 0.92, green: 0.92, blue: 0.94)
    let rowBg = dark ? Color.white.opacity(0.05) : Color.white

    return HStack(spacing: 0) {
      mockSettingsSidebar(background: sidebarBg)

      VStack(alignment: .leading, spacing: 14) {
        HStack {
          Image(systemName: "chevron.left").foregroundStyle(.secondary)
          Text(isTopLevelPrivacyList ? "Privacy & Security" : "Full Disk Access")
            .font(.system(size: 15, weight: .semibold))
          Spacer()
        }
        .padding(.top, 16)

        if isTopLevelPrivacyList {
          mockPrivacyListSection(rowBackground: rowBg)
        } else {
          mockFullDiskAccessSection(rowBackground: rowBg, toggledOn: toggledOn)
        }
      }
      .padding(.horizontal, 20)
      .frame(maxWidth: .infinity, maxHeight: .infinity)
      .background(bg)
    }
    .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
    .overlay {
      RoundedRectangle(cornerRadius: 14, style: .continuous)
        .strokeBorder(Color.primary.opacity(0.14), lineWidth: 0.8)
    }
    .shadow(color: .black.opacity(0.28), radius: 20, y: 10)
  }

  /// 渲染模拟系统设置窗口左侧边栏。
  private func mockSettingsSidebar(background: Color) -> some View {
    VStack(alignment: .leading, spacing: 10) {
      HStack(spacing: 7) {
        Circle().fill(Color(red: 0.99, green: 0.38, blue: 0.36)).frame(width: 11, height: 11)
        Circle().fill(Color(red: 0.99, green: 0.74, blue: 0.25)).frame(width: 11, height: 11)
        Circle().fill(Color(red: 0.24, green: 0.80, blue: 0.35)).frame(width: 11, height: 11)
      }
      .padding(.top, 14)
      .padding(.bottom, 12)

      ForEach(["Wi-Fi", "网络", "通用", "外观", "隐私与安全性", "桌面与程序坞"], id: \.self) { label in
        HStack(spacing: 8) {
          Circle()
            .fill(label == "隐私与安全性" ? Color.blue : Color.secondary.opacity(0.35))
            .frame(width: 18, height: 18)
          Text(label)
            .font(.system(size: 12.5, weight: label == "隐私与安全性" ? .semibold : .regular))
            .foregroundStyle(label == "隐私与安全性" ? .white : .primary)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
          label == "隐私与安全性" ? Color.blue : Color.clear,
          in: RoundedRectangle(cornerRadius: 7, style: .continuous)
        )
      }
      Spacer()
    }
    .padding(.horizontal, 12)
    .frame(width: 210)
    .background(background)
  }

  /// 渲染模拟系统设置隐私与安全性一级列表。
  private func mockPrivacyListSection(rowBackground: Color) -> some View {
    Group {
      VStack(spacing: 1) {
        ForEach(
          [
            ("Full Disk Access", "7", true),
            ("Input Monitoring", "0", false),
            ("Remote Desktop", "0", false),
            ("Screen & System Audio Recording", "10", false),
            ("System & App Protection Override", "8", false),
          ], id: \.0
        ) { name, count, isFDA in
          HStack {
            RoundedRectangle(cornerRadius: 6)
              .fill(isFDA ? Color.gray : Color.blue.opacity(0.3))
              .frame(width: 24, height: 24)
            Text(name)
              .font(.system(size: 13, weight: isFDA ? .semibold : .regular))
            Spacer()
            Text(count)
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
            Image(systemName: "chevron.right")
              .font(.system(size: 11))
              .foregroundStyle(.tertiary)
          }
          .padding(.horizontal, 12)
          .padding(.vertical, 10)
          .background(rowBackground)
        }
      }
      .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))
      Spacer()
    }
  }

  /// 渲染模拟系统设置完全磁盘访问应用开关列表。
  private func mockFullDiskAccessSection(rowBackground: Color, toggledOn: Bool) -> some View {
    Group {
      Text("允许以下应用程序访问所有文件（包括系统管理文件与用户文稿）。")
        .font(.system(size: 11.5))
        .foregroundStyle(.secondary)

      VStack(spacing: 1) {
        ForEach(
          [
            ("Terminal", true),
            ("OhMyMac", toggledOn),
            ("iTerm", true),
            ("OrbStack", false),
          ], id: \.0
        ) { name, enabled in
          HStack {
            RoundedRectangle(cornerRadius: 6)
              .fill(
                name == "OhMyMac"
                  ? OhMyMacTheme.accentBlue.opacity(0.25) : Color.secondary.opacity(0.2)
              )
              .frame(width: 24, height: 24)
            Text(name)
              .font(.system(size: 13, weight: name == "OhMyMac" ? .semibold : .regular))
            Spacer()
            ZStack(alignment: enabled ? .trailing : .leading) {
              Capsule()
                .fill(enabled ? Color.blue : Color.secondary.opacity(0.3))
                .frame(width: 34, height: 19)
              Circle()
                .fill(.white)
                .frame(width: 15, height: 15)
                .padding(2)
            }
          }
          .padding(.horizontal, 12)
          .padding(.vertical, 10)
          .background(rowBackground)
        }
      }
      .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

      Spacer()

      HStack(spacing: 10) {
        Text("+")
          .font(.system(size: 16, weight: .medium))
          .frame(width: 24, height: 24)
        Text("−")
          .font(.system(size: 16, weight: .medium))
          .foregroundStyle(.secondary)
          .frame(width: 24, height: 24)
        Spacer()
      }
      .padding(.bottom, 14)
    }
  }

  /// 为指定视图创建带外观配置的离屏宿主窗口。
  func makeWindow<V: View>(
    rootView: V,
    size: CGSize,
    dark: Bool
  ) -> (NSWindow, NSHostingView<AnyView>) {
    let appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
    let styledRoot = AnyView(
      rootView
        .environment(\.colorScheme, dark ? .dark : .light)
        .environment(\.locale, LocalizationStore.shared.effectiveLocale)
        .frame(width: size.width, height: size.height)
    )
    let hostingView = NSHostingView(rootView: styledRoot)
    hostingView.safeAreaRegions = []
    hostingView.sizingOptions = []
    hostingView.frame = CGRect(origin: .zero, size: size)
    hostingView.appearance = appearance

    let window = NSWindow(
      contentRect: CGRect(origin: .zero, size: size),
      styleMask: [.titled, .closable, .miniaturizable, .resizable, .fullSizeContentView],
      backing: .buffered,
      defer: false
    )
    window.isReleasedWhenClosed = false
    window.appearance = appearance
    window.titlebarAppearsTransparent = true
    window.titleVisibility = .hidden
    window.isOpaque = true
    window.backgroundColor =
      dark
      ? NSColor(red: 0.075, green: 0.095, blue: 0.135, alpha: 1.0)
      : NSColor(red: 0.935, green: 0.953, blue: 0.982, alpha: 1.0)
    window.contentView = hostingView
    window.setContentSize(size)
    window.layoutIfNeeded()
    hostingView.layoutSubtreeIfNeeded()
    return (window, hostingView)
  }

  /// 将目标视图按高分屏比例离屏渲染并保存为 PNG 文件。
  func capture<V: View>(
    _ view: V,
    filename: String,
    size: CGSize,
    dark: Bool,
    in directory: URL
  ) throws {
    let (window, hostingView) = makeWindow(rootView: view, size: size, dark: dark)
    defer { window.close() }

    RunLoop.main.run(until: Date(timeIntervalSinceNow: 0.05))
    window.layoutIfNeeded()
    hostingView.layoutSubtreeIfNeeded()

    let scale: CGFloat = 2.0
    let pixelWidth = Int(size.width * scale)
    let pixelHeight = Int(size.height * scale)

    guard
      let rep = NSBitmapImageRep(
        bitmapDataPlanes: nil,
        pixelsWide: pixelWidth,
        pixelsHigh: pixelHeight,
        bitsPerSample: 8,
        samplesPerPixel: 4,
        hasAlpha: true,
        isPlanar: false,
        colorSpaceName: .deviceRGB,
        bytesPerRow: 0,
        bitsPerPixel: 0
      )
    else {
      Issue.record("Failed to allocate bitmap rep for \(filename)")
      return
    }
    rep.size = size

    hostingView.cacheDisplay(in: hostingView.bounds, to: rep)

    guard let pngData = rep.representation(using: .png, properties: [:]) else {
      Issue.record("Failed to encode PNG for \(filename)")
      return
    }

    let destination = directory.appendingPathComponent(filename)
    try pngData.write(to: destination)
    #expect(FileManager.default.fileExists(atPath: destination.path))
    #expect(pngData.count > 1_000)
  }
}
