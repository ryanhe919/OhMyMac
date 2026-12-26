// 软件详情检查器与窄窗悬浮抽屉容器视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 窄窗模式下以悬浮遮罩形式呈现的软件详情检查器视图。
public struct FloatingSoftwareInspector: View {
  public let item: SoftwareItem
  private let store: SoftwareStore?
  public let onClose: () -> Void
  @Environment(\.colorScheme) private var scheme
  @Environment(\.macLayout) private var layout

  /// 创建悬浮式软件详情检查器实例。
  public init(item: SoftwareItem, store: SoftwareStore? = nil, onClose: @escaping () -> Void) {
    self.item = item
    self.store = store
    self.onClose = onClose
  }

  public var body: some View {
    ZStack(alignment: .trailing) {
      Theme.veil.opacity(scheme == .dark ? 0.53 : 0.28)
        .contentShape(Rectangle())
        .onTapGesture(perform: onClose)
        .accessibilityHidden(true)
      SoftwareInspector(item: item, store: store, onClose: onClose)
        .frame(width: layout.inspector)
        .shadow(color: .black.opacity(0.20), radius: 22, y: 9)
        .padding(8)
    }
    .accessibilityElement(children: .contain)
    .accessibilityAddTraits(.isModal)
  }
}

/// 展示软件基础元数据、存储占用、治理信息与快捷操作的检查器视图。
struct SoftwareInspector: View {
  let item: SoftwareItem
  let store: SoftwareStore?
  let onClose: () -> Void

  @Environment(\.macLayout) var layout
  @Environment(\.colorScheme) var scheme
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.fullDiskAccessActions) var fdaActions
  @Environment(\.aiReviewCoordinator) var aiCoordinator
  @Environment(\.aiConfigActions) var aiConfigActions
  @State private var copied = false
  @State var showSecurityAIUnconfigured = false
  @FocusState private var closeFocused: Bool

  var breakdown: AppStorageBreakdown? {
    store?.breakdowns[item.id]
  }

  var isLoadingBreakdown: Bool {
    store?.loadingBreakdownIDs.contains(item.id) ?? false
  }

  var launchItems: [LaunchItemRecord] {
    store?.launchItemsByAppID[item.id] ?? []
  }

  var isLoadingLaunchItems: Bool {
    store?.loadingLaunchItemsIDs.contains(item.id) ?? false
  }

  var tccResult: TccInspectionResult? {
    store?.tccResultsByAppID[item.id]
  }

  var isLoadingTcc: Bool {
    store?.loadingTccIDs.contains(item.id) ?? false
  }

  var updateStatus: SoftwareUpdateStatus {
    store?.updateStatus(for: item) ?? (item.source == .system ? .systemManaged : .unchecked)
  }

  var isRunning: Bool {
    store?.isRunning(item) ?? false
  }

  var safeCacheArtifacts: [AssociatedArtifact] {
    breakdown?.artifacts.filter { $0.safeToClean && $0.confidence == .exact } ?? []
  }

  var safeCacheBytes: UInt64 {
    safeCacheArtifacts.reduce(0) { $0 &+ ($1.sizeBytes ?? 0) }
  }

  var body: some View {
    let dockedShape = RoundedRectangle(cornerRadius: 26, style: .continuous)
    VStack(spacing: 0) {
      OhMyMacScrollView(trailingInset: 0) {
        VStack(spacing: 0) {
          identity
          inspectorModePills
            .padding(.bottom, 12)
          storageBreakdownCard
            .padding(.bottom, 10)
          MacRule()
          VStack(spacing: 0) {
            pair(
              L10n.tr("inspector.arch"),
              architectureDisplayText,
              highlight: architectureHighlightColor
            )
            if let identifier = item.bundleID {
              pair("Bundle ID", identifier, technical: true)
            }
            if let token = item.brewToken {
              pair(L10n.tr("inspector.brewToken"), token, technical: true)
            }
            pair(L10n.tr("inspector.lastUsed"), item.relativeLastUsedTitle)
            pair(
              L10n.tr("inspector.runState"),
              isRunning ? L10n.tr("inspector.running") : L10n.tr("inspector.notRunning"),
              highlight: isRunning ? Theme.safeEmerald : nil
            )
            pair(
              L10n.tr("inspector.safetyPolicy"),
              item.isProtected
                ? L10n.tr("inspector.policyProtected") : L10n.tr("inspector.policyTrashFirst"),
              locked: item.isProtected
            )
          }
          .padding(.vertical, 8)
          if item.isAppBundleCandidate {
            MacRule()
            securityMetadataSection
          }
          MacRule()
          if item.source != .homebrewFormula {
            governanceSection
            MacRule()
          }
          installationPath
        }
        .padding(.horizontal, 18)
      }
      .id(item.id)

      bottomActionStack
        .padding(.horizontal, 14)
        .padding(.top, 8)
        .padding(.bottom, layout.short ? 12 : 14)
    }
    .background {
      if layout.floatingInspector {
        if #available(macOS 26.0, *) {
          let shape = ConcentricRectangle(
            corners: .concentric(minimum: .fixed(12)), isUniform: true)
          if reduceTransparency {
            shape.fill(Theme.panel)
          } else {
            ZStack {
              shape.fill(.regularMaterial)
              shape.fill(Theme.panel.opacity(scheme == .dark ? 0.68 : 0.72))
            }
          }
        } else {
          let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
          if reduceTransparency {
            shape.fill(Theme.panel)
          } else {
            ZStack {
              shape.fill(.regularMaterial)
              shape.fill(Theme.panel.opacity(scheme == .dark ? 0.68 : 0.72))
            }
          }
        }
      } else {
        if reduceTransparency {
          dockedShape.fill(Theme.soft)
        } else {
          ZStack {
            dockedShape.fill(.thinMaterial)
            dockedShape.fill(Theme.soft.opacity(scheme == .dark ? 0.78 : 0.82))
          }
        }
      }
    }
    .modifier(InspectorBorderAndClip(floating: layout.floatingInspector, dockedShape: dockedShape))
    .overlay(alignment: .topTrailing) {
      MacIconButton(
        L10n.tr("inspector.closeTooltip"), symbol: "xmark", style: .close, action: onClose
      )
      .keyboardShortcut(.cancelAction)
      .focused($closeFocused)
      .padding(13)
    }
    .onAppear { if layout.floatingInspector { closeFocused = true } }
    .onChange(of: item.id) { copied = false }
    .task(id: item.id) {
      if let store {
        await store.loadBreakdown(for: item)
        if item.source != .homebrewFormula {
          await store.loadGovernance(for: item)
        }
      }
    }
    .task(id: copied) {
      guard copied else { return }
      try? await Task.sleep(for: .seconds(1.5))
      if !Task.isCancelled { copied = false }
    }
  }

  private var identity: some View {
    VStack(spacing: 0) {
      SoftwareIcon(item: item, size: layout.short ? 58 : 66)
        .shadow(color: .blue.opacity(0.18), radius: 10, y: 7)
        .padding(.bottom, 5)

      Text(item.name)
        .font(.system(size: 18, weight: .semibold))
        .tracking(-0.35).multilineTextAlignment(.center)
        .lineLimit(2).truncationMode(.tail)
        .frame(maxWidth: 224)
        .help(item.name)

      Text("v\(item.version ?? L10n.tr("common.unknown")) · \(item.sourceTitle)")
        .font(.system(size: 12))
        .foregroundStyle(Theme.detail)
        .lineLimit(1).truncationMode(.middle)
        .padding(.top, 3)

      if case .updateAvailable(let latest, _, _, _, _, _) = updateStatus {
        HStack(spacing: 4) {
          Image(systemName: "arrow.down.circle.fill")
            .font(.system(size: 11))
          Text(L10n.tr("inspector.newVersion", latest))
            .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
        }
        .foregroundStyle(Theme.accentBlue)
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(Theme.accentBlue.opacity(0.13), in: Capsule())
        .padding(.top, 8)
      } else if case .pinned = updateStatus {
        HStack(spacing: 4) {
          Image(systemName: "pin.fill").font(.system(size: 10))
          Text(L10n.tr("inspector.pinnedBadge"))
            .font(.system(size: 11, weight: .semibold))
        }
        .foregroundStyle(Theme.brewAmber)
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(Theme.brewAmber.opacity(0.13), in: Capsule())
        .padding(.top, 8)
      }
    }
    .padding(.top, layout.short ? 12 : 16)
    .padding(.bottom, 10)
    .frame(maxWidth: .infinity)
    .background {
      RadialGradient(
        colors: [.blue.opacity(0.15), .clear],
        center: .init(x: 0.52, y: 0.30), startRadius: 0, endRadius: 130)
    }
  }

  private var inspectorModePills: some View {
    let count = breakdown?.artifacts.count ?? 0
    return HStack(spacing: 3) {
      Text(L10n.tr("inspector.tab.overview"))
        .font(.system(size: 12, weight: .semibold))
        .foregroundStyle(Theme.ink)
        .frame(maxWidth: .infinity, minHeight: 26)
        .background(Theme.paper.opacity(scheme == .dark ? 0.75 : 0.92), in: Capsule())

      Button {
        store?.openDeepFileCleaner(for: item, preset: .cachesOnly)
      } label: {
        HStack(spacing: 4) {
          Text(L10n.tr("inspector.tab.files"))
          if count > 0 {
            Text("(\(count))")
              .monospacedDigit()
          }
        }
        .font(.system(size: 12, weight: .medium))
        .foregroundStyle(Theme.accentBlue)
        .frame(maxWidth: .infinity, minHeight: 26)
        .contentShape(Capsule())
      }
      .buttonStyle(.plain)
      .help(L10n.tr("inspector.tab.filesTooltip"))
    }
    .padding(3)
    .background(Theme.field.opacity(0.7), in: Capsule())
  }

  private var storageBreakdownCard: some View {
    let binary = breakdown?.binaryBytes ?? (item.diskBytes ?? 0)
    let data = breakdown?.userDataBytes ?? 0
    let cache = breakdown?.cacheBytes ?? 0
    let total = binary &+ data &+ cache &+ (breakdown?.otherBytes ?? 0)

    return VStack(alignment: .leading, spacing: 6) {
      HStack {
        Text(L10n.tr("inspector.storage"))
          .font(.system(size: 11.5, weight: .medium))
          .foregroundStyle(Theme.detail)
        Spacer()
        if isLoadingBreakdown {
          ProgressView().controlSize(.mini)
        } else {
          let totalText = ByteCountFormatter.string(
            fromByteCount: Int64(clamping: total), countStyle: .file)
          Text(L10n.tr("inspector.totalSize", totalText))
            .font(.system(size: 11.5, weight: .semibold).monospacedDigit())
        }
      }

      StorageCompositionBar(
        segments: [
          .init(
            id: "bin", label: L10n.tr("inspector.segment.binary"), bytes: binary,
            color: Theme.primaryButton),
          .init(
            id: "data", label: L10n.tr("inspector.segment.data"), bytes: data,
            color: Theme.storeIndigo),
          .init(
            id: "cache", label: L10n.tr("inspector.segment.cache"), bytes: cache,
            color: Theme.safeEmerald),
        ],
        showLegend: true
      )
    }
  }

  /// 渲染自适应排版的属性键值展示行。
  private func pair(
    _ title: String,
    _ value: String,
    technical: Bool = false,
    locked: Bool = false,
    highlight: Color? = nil
  ) -> some View {
    let label = Text(title).font(.system(size: 12)).foregroundStyle(Theme.detail).fixedSize()
    let detail = HStack(spacing: 4) {
      if locked { Image(systemName: "lock").font(.system(size: 10.5)) }
      Text(value).textSelection(.enabled).help(value)
        .font(
          technical
            ? .system(size: 11.5, design: .monospaced) : .system(size: 12.5, weight: .medium)
        )
        .foregroundStyle(highlight ?? Theme.ink)
    }
    return ViewThatFits(in: .horizontal) {
      HStack(spacing: 10) {
        label
        Spacer(minLength: 0)
        detail.fixedSize()
      }
      VStack(alignment: .leading, spacing: 3) {
        label
        detail.fixedSize(horizontal: false, vertical: true)
      }
      .padding(.vertical, 4)
    }
    .frame(maxWidth: .infinity, minHeight: layout.short ? 24 : 26, alignment: .leading)
  }

  private var installationPath: some View {
    VStack(alignment: .leading, spacing: 5) {
      HStack {
        Text(L10n.tr("inspector.installPath")).font(.system(size: 12)).foregroundStyle(Theme.detail)
        Spacer()
        MacIconButton(
          copied ? L10n.tr("common.copied") : L10n.tr("common.copyPath"),
          symbol: copied ? "checkmark" : "doc.on.doc",
          style: .accessory
        ) {
          item.copyPath()
          copied = true
        }
      }
      Text(item.installPath)
        .font(.system(size: 11.5, design: .monospaced))
        .fixedSize(horizontal: false, vertical: true)
        .textSelection(.enabled)
        .help(item.installPath)
        .padding(.horizontal, 10)
        .padding(.vertical, 7)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(
          Theme.field.opacity(0.65), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
    }
    .padding(.top, 10)
    .padding(.bottom, 10)
  }
}

/// 根据悬浮或停靠状态应用检查器边框与裁切样式的视图修饰器。
private struct InspectorBorderAndClip: ViewModifier {
  let floating: Bool
  let dockedShape: RoundedRectangle

  /// 为检查器主体附加对应的边框描边与圆角裁切。
  func body(content: Content) -> some View {
    if floating {
      if #available(macOS 26.0, *) {
        let shape = ConcentricRectangle(corners: .concentric(minimum: .fixed(12)), isUniform: true)
        content
          .clipShape(shape)
          .overlay(shape.stroke(Theme.edge, lineWidth: 2).clipShape(shape))
      } else {
        let shape = RoundedRectangle(cornerRadius: 12, style: .continuous)
        content
          .clipShape(shape)
          .overlay(shape.strokeBorder(Theme.edge, lineWidth: 1))
      }
    } else {
      content
        .clipShape(dockedShape)
        .overlay(dockedShape.strokeBorder(Theme.line, lineWidth: 1))
    }
  }
}
