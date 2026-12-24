// 渲染 60fps SwiftUI Canvas 交互式 Circle Packing 气泡图与底部焦点节点快捷操作条。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 基于 SwiftUI Canvas 实现的高性能 Circle Packing 交互式气泡图画布。
struct SpaceLensBubbleCanvasView: View {
  @Bindable var store: SpaceLensStore
  let nodes: [SpaceLensNode]

  @Environment(\.colorScheme) private var colorScheme
  @State private var canvasSize: CGSize = .zero

  private var packedBubbles: [PackedBubble] {
    SpaceLensLayoutEngine.packCircles(
      nodes: nodes,
      in: CGRect(origin: .zero, size: canvasSize),
      padding: 14
    )
  }

  var body: some View {
    VStack(spacing: 8) {
      GlassSurfaceCard(padding: 0, cornerRadius: 16) {
        GeometryReader { proxy in
          let size = proxy.size
          let bubbles = SpaceLensLayoutEngine.packCircles(
            nodes: nodes,
            in: CGRect(origin: .zero, size: size),
            padding: 14
          )
          Canvas { context, _ in
            drawBubbles(bubbles, in: &context)
          }
          .contentShape(Rectangle())
          .onContinuousHover { phase in
            handleHover(phase: phase, bubbles: bubbles)
          }
          .gesture(
            SpatialTapGesture().onEnded { value in
              if let hit = SpaceLensLayoutEngine.hitTestBubble(at: value.location, in: bubbles) {
                store.handlePrimaryNodeActivation(hit.node)
              }
            }
          )
          .onAppear {
            canvasSize = size
          }
          .onChange(of: size) { _, next in
            canvasSize = next
          }
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)

      SpaceLensNodeInspectorStrip(store: store)
    }
  }

  /// 在 Canvas 上下文内批量绘制全部气泡的玻璃渐变填充、高光描边、队列标记与自适应文字标签。
  private func drawBubbles(_ bubbles: [PackedBubble], in context: inout GraphicsContext) {
    let hoveredID = store.hoveredNodeID
    let selectedID = store.selectedNodeID

    for bubble in bubbles {
      let node = bubble.node
      let isHovered = bubble.id == hoveredID
      let isSelected = bubble.id == selectedID
      let isQueued = node.canQueueForTrash && store.isPathQueued(node.path)
      let tint = SpaceLensFormatting.nodeTint(
        for: node,
        rank: bubble.rank,
        colorScheme: colorScheme
      )

      drawBubbleOrb(
        bubble: bubble,
        tint: tint,
        isHovered: isHovered,
        isSelected: isSelected,
        isQueued: isQueued,
        in: &context
      )
      drawBubbleLabels(bubble: bubble, in: &context)
    }
  }

  /// 绘制单个气泡的阴影、径向玻璃质感填充、高光环与只读/入队状态描边。
  private func drawBubbleOrb(
    bubble: PackedBubble,
    tint: Color,
    isHovered: Bool,
    isSelected: Bool,
    isQueued: Bool,
    in context: inout GraphicsContext
  ) {
    let rect = bubble.boundingRect
    let circlePath = Path(ellipseIn: rect)
    let isProtected = bubble.node.isProtected
    let fillAlpha = fillOpacity(
      isProtected: isProtected, isHovered: isHovered, isSelected: isSelected)

    if isHovered || isSelected {
      let haloRect = rect.insetBy(dx: -3, dy: -3)
      context.stroke(
        Path(ellipseIn: haloRect),
        with: .color(tint.opacity(colorScheme == .dark ? 0.55 : 0.42)),
        lineWidth: 2.5
      )
    }

    let gradient = Gradient(colors: [
      tint.opacity(min(fillAlpha + 0.14, 0.96)),
      tint.opacity(fillAlpha),
      tint.opacity(max(fillAlpha - 0.14, 0.18)),
    ])
    let highlightCenter = CGPoint(
      x: bubble.center.x - bubble.radius * 0.28,
      y: bubble.center.y - bubble.radius * 0.30
    )
    context.fill(
      circlePath,
      with: .radialGradient(
        gradient,
        center: highlightCenter,
        startRadius: bubble.radius * 0.08,
        endRadius: bubble.radius * 1.15
      )
    )

    let innerHighlightRect = rect.insetBy(dx: 1.5, dy: 1.5)
    context.stroke(
      Path(ellipseIn: innerHighlightRect),
      with: .linearGradient(
        Gradient(colors: [
          Color.white.opacity(colorScheme == .dark ? 0.34 : 0.72),
          Color.white.opacity(0.02),
        ]),
        startPoint: CGPoint(x: rect.midX, y: rect.minY),
        endPoint: CGPoint(x: rect.midX, y: rect.maxY)
      ),
      lineWidth: 1.0
    )

    drawBubbleBorder(
      circlePath: circlePath,
      tint: tint,
      isProtected: isProtected,
      isQueued: isQueued,
      isEmphasized: isHovered || isSelected,
      in: &context
    )

    if isQueued && bubble.radius >= 16 {
      drawQueuedBadge(for: bubble, in: &context)
    }
  }

  /// 按节点保护态、入队态与悬停态绘制外圈边框样式。
  private func drawBubbleBorder(
    circlePath: Path,
    tint: Color,
    isProtected: Bool,
    isQueued: Bool,
    isEmphasized: Bool,
    in context: inout GraphicsContext
  ) {
    if isProtected {
      context.stroke(
        circlePath,
        with: .color(Theme.detail.opacity(0.65)),
        style: StrokeStyle(lineWidth: 1.3, dash: [4, 3])
      )
      return
    }
    if isQueued {
      context.stroke(
        circlePath,
        with: .color(Theme.dangerCoral),
        lineWidth: 2.2
      )
      return
    }
    context.stroke(
      circlePath,
      with: .color(tint.opacity(isEmphasized ? 0.95 : 0.65)),
      lineWidth: isEmphasized ? 2.0 : 1.0
    )
  }

  /// 在已加入待清理队列的气泡右上边缘绘制高对比勾选徽章。
  private func drawQueuedBadge(for bubble: PackedBubble, in context: inout GraphicsContext) {
    let badgeRadius: CGFloat = min(max(bubble.radius * 0.18, 7), 10)
    let offset = bubble.radius * 0.66
    let center = CGPoint(x: bubble.center.x + offset, y: bubble.center.y - offset)
    let badgeRect = CGRect(
      x: center.x - badgeRadius,
      y: center.y - badgeRadius,
      width: badgeRadius * 2,
      height: badgeRadius * 2
    )
    context.fill(Path(ellipseIn: badgeRect), with: .color(Theme.dangerCoral))
    context.stroke(Path(ellipseIn: badgeRect), with: .color(Color.white), lineWidth: 1.2)
    let checkText = context.resolve(
      Text("✓")
        .font(.system(size: badgeRadius * 1.15, weight: .bold))
        .foregroundStyle(Color.white)
    )
    context.draw(checkText, at: center, anchor: .center)
  }

  /// 依据气泡半径动态决定是否渲染名称与字节大小，彻底杜绝文字溢出或重叠。
  private func drawBubbleLabels(bubble: PackedBubble, in context: inout GraphicsContext) {
    let r = bubble.radius
    guard r >= 22 else { return }

    let primaryColor: Color =
      bubble.node.isProtected
      ? (colorScheme == .dark ? Color.white.opacity(0.75) : Color.black.opacity(0.65))
      : Color.white
    let secondaryColor = primaryColor.opacity(0.86)
    let sizeText = SpaceLensFormatting.formatBytes(bubble.node.sizeBytes)

    if r < 38 {
      let compact = context.resolve(
        Text(sizeText)
          .font(.system(size: 10, weight: .semibold).monospacedDigit())
          .foregroundStyle(primaryColor)
      )
      context.draw(compact, at: bubble.center, anchor: .center)
      return
    }

    let maxChars = max(Int(r / 4.4), 6)
    let title = truncateTitle(bubble.node.displayTitle, maxChars: maxChars)
    let titleFontSize = min(max(r * 0.19, 11), 15)
    let sizeFontSize = min(max(r * 0.145, 9.5), 12)
    let prefix = bubble.node.isProtected ? "🔒 " : ""

    let resolvedTitle = context.resolve(
      Text("\(prefix)\(title)")
        .font(.system(size: titleFontSize, weight: .semibold))
        .foregroundStyle(primaryColor)
    )
    let resolvedSize = context.resolve(
      Text(sizeText)
        .font(.system(size: sizeFontSize, weight: .medium).monospacedDigit())
        .foregroundStyle(secondaryColor)
    )

    context.draw(
      resolvedTitle,
      at: CGPoint(x: bubble.center.x, y: bubble.center.y - sizeFontSize * 0.62),
      anchor: .center
    )
    context.draw(
      resolvedSize,
      at: CGPoint(x: bubble.center.x, y: bubble.center.y + titleFontSize * 0.66),
      anchor: .center
    )
  }

  /// 计算气泡在不同保护与交互状态下的玻璃主体填充透明度。
  private func fillOpacity(isProtected: Bool, isHovered: Bool, isSelected: Bool) -> Double {
    if isProtected {
      return colorScheme == .dark ? 0.34 : 0.38
    }
    if isHovered || isSelected {
      return colorScheme == .dark ? 0.84 : 0.88
    }
    return colorScheme == .dark ? 0.68 : 0.78
  }

  /// 处理画布连续悬停事件并更新当前高亮气泡标识。
  private func handleHover(phase: HoverPhase, bubbles: [PackedBubble]) {
    switch phase {
    case .active(let location):
      let hitID = SpaceLensLayoutEngine.hitTestBubble(at: location, in: bubbles)?.id
      if store.hoveredNodeID != hitID {
        store.hoveredNodeID = hitID
      }
    case .ended:
      if store.hoveredNodeID != nil {
        store.hoveredNodeID = nil
      }
    }
  }

  /// 按气泡可用宽度截断过长节点名称并在末尾补全省略号。
  private func truncateTitle(_ raw: String, maxChars: Int) -> String {
    guard raw.count > maxChars, maxChars > 2 else { return raw }
    return String(raw.prefix(maxChars - 1)) + "…"
  }
}

/// 在气泡图与矩形树图底部展示当前悬停或选中节点的完整信息与快捷动作条。
struct SpaceLensNodeInspectorStrip: View {
  @Bindable var store: SpaceLensStore

  var body: some View {
    GlassSurfaceCard(padding: 10, cornerRadius: 13) {
      if let node = store.focusedNode {
        focusedNodeBar(for: node)
      } else {
        idleHintBar
      }
    }
    .frame(height: 50)
  }

  /// 渲染当前焦点节点的名称、大小占比、保护标识及下钻/预览/定位/入队快捷按钮。
  private func focusedNodeBar(for node: SpaceLensNode) -> some View {
    let queued = node.canQueueForTrash && store.isPathQueued(node.path)
    return HStack(spacing: 10) {
      Image(systemName: node.isProtected ? "lock.shield.fill" : node.kind.systemImage)
        .font(.system(size: 14, weight: .semibold))
        .foregroundStyle(node.isProtected ? Theme.detail : Theme.accentBlue)
        .frame(width: 22)

      VStack(alignment: .leading, spacing: 1) {
        HStack(spacing: 6) {
          TruncatedTooltipText(
            node.displayTitle,
            font: .system(size: 12.5, weight: .semibold),
            color: Theme.ink
          )
          if node.isProtected {
            StatusBadge(L10n.tr("spaceLens.badge.protected"), tint: Theme.detail, maxWidth: 100)
          } else if node.isRestricted {
            StatusBadge(L10n.tr("spaceLens.badge.restricted"), tint: Theme.brewAmber, maxWidth: 96)
          } else if queued {
            StatusBadge(L10n.tr("spaceLens.badge.queued"), tint: Theme.dangerCoral, maxWidth: 96)
          }
        }
        Text(
          "\(SpaceLensFormatting.formatBytes(node.sizeBytes)) · "
            + L10n.tr(
              "spaceLens.hud.shareAndCount",
              SpaceLensFormatting.formatShare(node.shareOfParent),
              Int64(node.itemCount)
            )
        )
        .font(.system(size: 11, weight: .medium).monospacedDigit())
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
      }
      .frame(minWidth: 0, maxWidth: .infinity, alignment: .leading)

      nodeActionButtons(for: node, queued: queued)
    }
  }

  /// 渲染焦点节点对应的打开目录、加入清单、快速查看与访达定位图标按钮组。
  private func nodeActionButtons(for node: SpaceLensNode, queued: Bool) -> some View {
    HStack(spacing: 6) {
      if node.canDrillDown {
        MacIconButton(
          L10n.tr("spaceLens.action.drillDown"),
          symbol: "arrow.down.right.circle",
          style: .quiet
        ) {
          store.drillDown(into: node)
        }
      }
      if node.kind != .otherAggregated {
        MacIconButton(
          L10n.tr("spaceLens.action.quickLook"),
          symbol: "eye",
          style: .quiet
        ) {
          store.previewInQuickLook(path: node.path)
        }
        MacIconButton(
          L10n.tr("spaceLens.action.revealFinder"),
          symbol: "folder",
          style: .quiet
        ) {
          store.revealInFinder(path: node.path)
        }
      }
      if node.canQueueForTrash {
        Button {
          store.toggleQueueItem(for: node)
        } label: {
          Image(systemName: queued ? "checkmark.circle.fill" : "trash")
            .font(.system(size: 13.5, weight: .semibold))
            .foregroundStyle(queued ? Theme.dangerCoral : Theme.detail)
            .frame(width: 26, height: 26)
            .background(
              queued ? Theme.dangerCoral.opacity(0.14) : Color.clear,
              in: Circle()
            )
            .contentShape(Circle())
        }
        .buttonStyle(.plain)
        .help(
          queued
            ? L10n.tr("spaceLens.action.removeFromQueue")
            : L10n.tr("spaceLens.action.addToQueue")
        )
      }
    }
  }

  private var idleHintBar: some View {
    HStack(spacing: 8) {
      Image(systemName: "hand.point.up.left.fill")
        .font(.system(size: 12))
        .foregroundStyle(Theme.accentBlue)
      Text(L10n.tr("spaceLens.hud.hint"))
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Theme.detail)
        .lineLimit(1)
        .truncationMode(.tail)
      Spacer(minLength: 0)
    }
  }
}
