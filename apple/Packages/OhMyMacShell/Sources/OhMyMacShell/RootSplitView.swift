import AppKit
import FeatureCleanup
import FeatureSoftware
import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

public struct RootSplitView: View {
  public static let checkForUpdatesNotification = Notification.Name(
    "dev.ohmymac.checkForUpdatesRequested"
  )
  public static let openUpdateSheetNotification = Notification.Name(
    "dev.ohmymac.openUpdateSheetRequested"
  )

  private let engine: any OhMyMacEngineProtocol
  @State private var selectedSection: AppSection
  @State private var softwareStore: SoftwareStore
  @State private var cleanupStore: CleanupStore
  @State private var updateManager: AppUpdateManager
  @State private var health: CoreHealthInfo
  @State private var fdaStatus: FullDiskAccessStatus
  @State private var isShowingFDAGuide = false
  @State private var isShowingUpdateSheet = false
  @State private var localization = LocalizationStore.shared
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @State private var titlebarInset: CGFloat = 0
  private let onActiveOperationsChange: (@MainActor (Bool) -> Void)?

  public init(
    engine: any OhMyMacEngineProtocol,
    initialSection: AppSection = .software,
    softwareStore: SoftwareStore? = nil,
    cleanupStore: CleanupStore? = nil,
    updateManager: AppUpdateManager? = nil,
    onActiveOperationsChange: (@MainActor (Bool) -> Void)? = nil
  ) {
    self.engine = engine
    _selectedSection = State(initialValue: initialSection)
    _softwareStore = State(
      initialValue: softwareStore ?? SoftwareStore(engine: engine, initialSort: .sizeDescending))
    _cleanupStore = State(initialValue: cleanupStore ?? CleanupStore(engine: engine))
    _updateManager = State(initialValue: updateManager ?? AppUpdateManager.makePreview())
    _health = State(initialValue: engine.health())
    _fdaStatus = State(initialValue: MacOSHostServices.fullDiskAccessStatus())
    self.onActiveOperationsChange = onActiveOperationsChange
  }

  private var hasActiveOperations: Bool {
    softwareStore.hasActiveOperations || cleanupStore.isExecutingCleanup
  }

  public var body: some View {
    GeometryReader { proxy in
      let layout = MacLayout(size: proxy.size)
      let drawer =
        (layout.floatingInspector
          && selectedSection == .software
          && softwareStore.mode == .allApps
          && softwareStore.inspectingFilesItem == nil)
        ? softwareStore.selectedItem
        : nil
      ZStack(alignment: .trailing) {
        HStack(spacing: 0) {
          MacSidebar(
            selected: $selectedSection,
            updateBadgeCount: softwareStore.outdatedCount,
            cleanupBadgeText: cleanupStore.totalReclaimableBytes > 0
              ? Self.compactBytesBadge(cleanupStore.totalReclaimableBytes)
              : nil,
            availableAppUpdateTag: updateManager.isUpdateBannerVisible
              ? updateManager.availableRelease?.tagName
              : nil,
            onOpenAppUpdate: {
              isShowingUpdateSheet = true
            }
          ) {
            health = engine.health()
          }
          .frame(width: layout.sidebar)
          .padding([.leading, .vertical], 8)

          detailContent
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
            .padding(.leading, layout.narrow ? 20 : 27)
            .padding(.trailing, layout.narrow ? 20 : 26)
            .padding(.bottom, 20)
        }
        .blur(radius: !reduceTransparency && isShowingFDAGuide ? 3 : 0)
        .disabled(drawer != nil)
        .accessibilityHidden(drawer != nil)
        if let drawer {
          FloatingSoftwareInspector(item: drawer, store: softwareStore) {
            softwareStore.selectedItemID = nil
          }
        }
      }
      .environment(\.macLayout, layout)
      .environment(
        \.fullDiskAccessActions,
        FullDiskAccessActions(
          openGuide: {
            fdaStatus = MacOSHostServices.fullDiskAccessStatus()
            isShowingFDAGuide = true
          },
          startCoach: {
            startFDACoach()
          }
        )
      )
      .environment(\.locale, localization.effectiveLocale)
    }
    .font(.system(size: 13))
    .foregroundStyle(Theme.ink)
    .background(UnifiedAppBackdrop())
    .ignoresSafeArea(.container, edges: .top)
    // macOS adds the unified title bar to the scene's minimum content height.
    .frame(minWidth: 920, minHeight: 600 - titlebarInset)
    .onGeometryChange(for: CGFloat.self) {
      $0.safeAreaInsets.top
    } action: {
      titlebarInset = $0
    }
    .onChange(of: hasActiveOperations, initial: true) { _, active in
      onActiveOperationsChange?(active)
    }
    .onReceive(NotificationCenter.default.publisher(for: NSApplication.didBecomeActiveNotification))
    { _ in
      handleFDAStatusUpdate(MacOSHostServices.fullDiskAccessStatus())
    }
    .sheet(
      isPresented: $isShowingFDAGuide,
      onDismiss: {
        handleFDAStatusUpdate(MacOSHostServices.fullDiskAccessStatus())
      },
      content: {
        FullDiskAccessGuideView(
          initialStatus: fdaStatus,
          hasActiveOperations: hasActiveOperations,
          onRefreshStatus: {
            let current = MacOSHostServices.fullDiskAccessStatus()
            handleFDAStatusUpdate(current)
            return current
          },
          onClose: { isShowingFDAGuide = false }
        )
      }
    )
    // Audit P0 fix: host blocking sudo, trash, high-risk confirmation, and Manifest sheets at window level
    // so switching sidebar sections can never unmount or deadlock an in-flight prompt.
    .sheet(
      item: $softwareStore.pendingSudoPrompt,
      onDismiss: {
        if softwareStore.pendingSudoPrompt != nil {
          softwareStore.cancelSudoPrompt(openInTerminal: false)
        }
      }
    ) { prompt in
      SudoPasswordSheet(
        prompt: prompt,
        onSubmit: { password, remember in
          await softwareStore.submitSudoPassword(password, rememberForQueue: remember)
        },
        onCancel: {
          softwareStore.cancelSudoPrompt(openInTerminal: false)
        },
        onOpenInTerminal: {
          softwareStore.cancelSudoPrompt(openInTerminal: true)
        }
      )
    }
    .sheet(item: $softwareStore.pendingTrashRequest) { request in
      TrashConfirmationSheet(
        request: request,
        isExecuting: softwareStore.isMovingToTrash,
        onConfirm: { artifacts, appsToQuit in
          Task {
            await softwareStore.executeTrash(
              artifacts: artifacts,
              quitRunningApps: appsToQuit,
              isDestructiveReset: request.isDestructiveReset
            )
          }
        },
        onCancel: {
          softwareStore.pendingTrashRequest = nil
        }
      )
    }
    .sheet(item: $softwareStore.pendingHighRiskAction) { action in
      HighRiskConfirmationSheet(
        action: action,
        isExecuting: softwareStore.isExecutingGovernanceAction,
        onConfirm: {
          softwareStore.confirmPendingHighRiskAction()
        },
        onCancel: {
          softwareStore.cancelPendingHighRiskAction()
        }
      )
    }
    .sheet(isPresented: $softwareStore.isManifestSheetPresented) {
      ManifestSheet(
        store: softwareStore,
        initialTab: softwareStore.manifestInitialTab,
        onClose: {
          softwareStore.isManifestSheetPresented = false
        }
      )
    }
    .sheet(isPresented: $isShowingUpdateSheet) {
      AppUpdateSheetView(updateManager: updateManager) {
        isShowingUpdateSheet = false
      }
      .frame(width: 560, height: 470)
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.checkForUpdatesNotification)) { _ in
      isShowingUpdateSheet = true
      Task {
        await updateManager.checkForUpdates(userInitiated: true)
      }
    }
    .onReceive(NotificationCenter.default.publisher(for: Self.openUpdateSheetNotification)) { _ in
      isShowingUpdateSheet = true
    }
  }

  @ViewBuilder
  private var detailContent: some View {
    switch selectedSection {
    case .software:
      SoftwareDashboardView(store: softwareStore)
    case .deepCleanup:
      DeepCleanupDashboardView(store: cleanupStore)
    case .diagnostics:
      CoreDiagnosticsView(engine: engine, health: $health)
    }
  }

  private func startFDACoach() {
    FullDiskAccessCoachController.shared.start(
      canRelaunch: { !hasActiveOperations },
      onStatusChanged: { latest in
        handleFDAStatusUpdate(latest)
      }
    )
  }

  private func handleFDAStatusUpdate(_ latest: FullDiskAccessStatus) {
    let becameGranted = !fdaStatus.isGranted && latest.isGranted
    fdaStatus = latest
    guard becameGranted else { return }

    if let target = softwareStore.inspectingFilesItem ?? softwareStore.selectedItem {
      Task {
        await softwareStore.loadBreakdown(for: target, force: true)
        await softwareStore.loadGovernance(for: target, force: true)
      }
    }
    if softwareStore.spaceReport != nil {
      Task {
        await softwareStore.loadGlobalSpace(force: true)
      }
    }
  }

  private static func compactBytesBadge(_ bytes: UInt64) -> String {
    let b = Double(bytes)
    if b >= 1_000_000_000 {
      return String(format: "%.1fG", b / 1_000_000_000)
    } else if b >= 1_000_000 {
      return String(format: "%.0fM", b / 1_000_000)
    } else if b >= 1_000 {
      return String(format: "%.0fK", b / 1_000)
    }
    return "\(bytes)B"
  }
}

private struct MacSidebar: View {
  @Binding var selected: AppSection
  let updateBadgeCount: Int
  let cleanupBadgeText: String?
  let availableAppUpdateTag: String?
  let onOpenAppUpdate: () -> Void
  let refreshHealth: () -> Void
  @Environment(\.openSettings) private var openSettings
  @Environment(\.colorScheme) private var scheme
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.accessibilityReduceMotion) private var reduceMotion
  @Namespace private var sidebarNamespace
  @State private var hovered: AppSection?
  @State private var settingsHover = false
  @State private var appUpdateHover = false

  var body: some View {
    VStack(alignment: .leading, spacing: 0) {
      // Keep the top band clear for the window's native traffic lights.
      HStack(spacing: 10) {
        MacArtwork.mark.view(36)
        Text("OhMyMac").font(.system(size: 17, weight: .semibold)).tracking(-0.5)
      }
      .padding(.top, 52)
      .padding(.horizontal, 9)
      .padding(.bottom, 27)

      MacControlGroup(spacing: 4) {
        VStack(spacing: 4) {
          ForEach(AppSection.allCases) { section in
            let active = selected == section
            Button {
              if section == .diagnostics { refreshHealth() }
              if reduceMotion {
                selected = section
              } else {
                withAnimation(.snappy(duration: 0.24, extraBounce: 0.04)) {
                  selected = section
                }
              }
            } label: {
              row(
                section.title,
                section.systemImage,
                active: active,
                hover: hovered == section,
                badge: section == .software && updateBadgeCount > 0
                  ? "\(updateBadgeCount)" : (section == .deepCleanup ? cleanupBadgeText : nil),
                prominentBadge: section == .software
              )
            }
            .accessibilityAddTraits(active ? .isSelected : [])
            .onHover { hovered = $0 ? section : (hovered == section ? nil : hovered) }
          }
        }
      }
      Spacer(minLength: 10)
      if let availableAppUpdateTag {
        Button(action: onOpenAppUpdate) {
          row(
            L10n.tr("sidebar.newVersion"),
            "arrow.down.circle.fill",
            active: false,
            hover: appUpdateHover,
            badge: availableAppUpdateTag,
            prominentBadge: true
          )
        }
        .onHover { appUpdateHover = $0 }
        .help(L10n.tr("sidebar.newVersionTooltip", availableAppUpdateTag))
        .padding(.bottom, 4)
      }
      Button {
        refreshHealth()
        selected = .diagnostics
      } label: {
        HStack(spacing: 14) {
          Circle().fill(Color(red: 0.09, green: 0.72, blue: 0.44))
            .frame(width: 7, height: 7)
            .background(Circle().fill(Color.green.opacity(0.10)).padding(-3))
          Text(L10n.tr("sidebar.coreHealthy")).font(.system(size: 12))
          Image(systemName: "chevron.right").font(.system(size: 9)).foregroundStyle(Theme.detail)
        }
        .padding(.leading, 17)
        .padding(.bottom, 4)
        .frame(maxWidth: .infinity, minHeight: 39, alignment: .leading)
        .contentShape(Rectangle())
      }
      .help(L10n.tr("sidebar.viewDiagnostics"))

      Button {
        openSettings()
      } label: {
        row(L10n.tr("sidebar.settings"), "gearshape", active: false, hover: settingsHover)
      }
      .onHover { settingsHover = $0 }
      .help(L10n.tr("sidebar.openSettingsTooltip"))
    }
    .buttonStyle(.plain)
    .padding(.horizontal, 11)
    .padding(.bottom, 12)
    .background {
      if #available(macOS 26.0, *) {
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(12)), isUniform: true)
        shape.fill(Theme.sidebar)
          .overlay { if !reduceTransparency { refraction.clipShape(shape) } }
          .overlay(shape.stroke(Theme.edge, lineWidth: 1).clipShape(shape))
          .shadow(color: .black.opacity(scheme == .dark ? 0.15 : 0.045), radius: 9, y: 4)
      } else {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        shape.fill(Theme.sidebar)
          .overlay { if !reduceTransparency { refraction.clipShape(shape) } }
          .overlay(shape.strokeBorder(Theme.edge, lineWidth: 0.5))
          .shadow(color: .black.opacity(scheme == .dark ? 0.15 : 0.045), radius: 9, y: 4)
      }
    }
  }

  @ViewBuilder
  private func row(
    _ title: String,
    _ symbol: String,
    active: Bool,
    hover: Bool,
    badge: String? = nil,
    prominentBadge: Bool = true
  ) -> some View {
    let content = HStack(spacing: 11) {
      Image(systemName: symbol).font(.system(size: 16, weight: .medium))
        .foregroundStyle(active ? Theme.accentBlue : Theme.detail)
        .frame(width: 18).accessibilityHidden(true)
      Text(title).font(.system(size: 14, weight: active ? .semibold : .medium))
        .foregroundStyle(active ? Theme.sidebarLabel : Theme.ink)
        .lineLimit(1)
        .fixedSize()
      if let badge {
        Spacer(minLength: 4)
        Text(badge)
          .font(.system(size: 10.5, weight: .semibold).monospacedDigit())
          .foregroundStyle(prominentBadge ? Color.white : Theme.detail)
          .lineLimit(1)
          .fixedSize()
          .padding(.horizontal, 6)
          .frame(height: 18)
          .background(prominentBadge ? Theme.primaryButton : Theme.line, in: Capsule())
      }
    }
    .padding(.horizontal, 12)
    .frame(maxWidth: .infinity, minHeight: 38, alignment: .leading)
    .contentShape(Capsule())

    if active {
      if #available(macOS 26.0, *), !reduceTransparency {
        content
          .glassEffect(.regular.interactive(!reduceMotion), in: Capsule())
          .glassEffectID("sidebar-active", in: sidebarNamespace)
      } else {
        content.background(
          Theme.sidebarSelection.opacity(scheme == .dark ? 0.4 : 0.75),
          in: Capsule()
        )
      }
    } else {
      content.background(hover ? Theme.line : .clear, in: Capsule())
    }
  }

  private var refraction: some View {
    GeometryReader { proxy in
      let dark = scheme == .dark
      let size = proxy.size
      ZStack {
        RadialGradient(
          colors: [Color.indigo.opacity(dark ? 0.20 : 0.12), .clear],
          center: UnitPoint(x: 1, y: 0.69), startRadius: 0, endRadius: 250
        )
        RadialGradient(
          colors: [Color.blue.opacity(dark ? 0.33 : 0.24), .clear],
          center: .bottomLeading, startRadius: 0, endRadius: 310
        )
        Circle()
          .fill(
            LinearGradient(
              colors: [.white.opacity(dark ? 0.04 : 0.36), .clear], startPoint: .top,
              endPoint: .center)
          )
          .frame(width: 460, height: 460)
          .position(x: size.width + 18, y: size.height * 0.67 + 230)
        Circle()
          .stroke(Color.white.opacity(dark ? 0.035 : 0.20), lineWidth: 1)
          .background(Circle().fill(Color.cyan.opacity(0.035)))
          .frame(width: 456, height: 456)
          .position(x: size.width - 230, y: size.height * 0.57 + 228)
      }
      .frame(width: size.width, height: size.height)
    }
    .allowsHitTesting(false)
  }
}
