// 渲染带缓存布局的 SwiftUI Canvas 交互式 Squarified Treemap 矩形树图视图。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 缓存矩形树图切分结果，避免悬停高亮切换时重复计算图块坐标。
@MainActor
private final class TreemapLayoutCache {
  private var lastNodes: [SpaceLensNode] = []
  private var lastSize: CGSize = .zero
  private var cachedTiles: [TreemapTile] = []

  /// 当节点数组或画布尺寸未变化时直接返回缓存图块，否则重新切分矩形树图。
  func tiles(for nodes: [SpaceLensNode], in size: CGSize) -> [TreemapTile] {
    if size == lastSize && nodes == lastNodes {
      return cachedTiles
    }
    let computed = SpaceLensLayoutEngine.squarifiedTreemap(
      nodes: nodes,
      in: CGRect(origin: .zero, size: size),
      spacing: 5
    )
    lastNodes = nodes
    lastSize = size
    cachedTiles = computed
    return computed
  }
}

/// 使用 Squarified Treemap 布局以按面积成比例的圆角图块可视化目录空间分布。
struct SpaceLensTreemapView: View {
  @Bindable var store: SpaceLensStore
  let nodes: [SpaceLensNode]

  @Environment(\.colorScheme) private var colorScheme
  @State private var layoutCache = TreemapLayoutCache()

  var body: some View {
    VStack(spacing: 8) {
      GlassSurfaceCard(padding: 8, cornerRadius: 16) {
        GeometryReader { proxy in
          let tiles = layoutCache.tiles(for: nodes, in: proxy.size)
          Canvas { context, _ in
            drawTiles(tiles, in: &context)
          }
          .contentShape(Rectangle())
          .onContinuousHover { phase in
            handleHover(phase: phase, tiles: tiles)
          }
          .gesture(
            SpatialTapGesture(count: 2).onEnded { value in
              if let hit = SpaceLensLayoutEngine.hitTestTile(at: value.location, in: tiles) {
                store.handleCanvasDoubleClick(hit.node)
              }
            }
          )
          .simultaneousGesture(
            SpatialTapGesture(count: 1).onEnded { value in
              if let hit = SpaceLensLayoutEngine.hitTestTile(at: value.location, in: tiles) {
                store.handleCanvasSingleClick(hit.node)
              }
            }
          )
          .contextMenu {
            SpaceLensNodeContextMenuItems(store: store, node: store.focusedNode)
          }
        }
      }
      .frame(maxWidth: .infinity, maxHeight: .infinity)

      SpaceLensNodeInspectorStrip(store: store)
    }
  }

  /// 在 Canvas 上下文中绘制全部矩形树图图块、高对比状态边框与裁剪安全文字标签。
  private func drawTiles(_ tiles: [TreemapTile], in context: inout GraphicsContext) {
    let hoveredID = store.hoveredNodeID
    let selectedID = store.selectedNodeID

    for tile in tiles {
      let node = tile.node
      let isHovered = tile.id == hoveredID
      let isSelected = tile.id == selectedID
      let isQueued = node.canQueueForTrash && store.isPathQueued(node.path)
      let tint = SpaceLensFormatting.nodeTint(
        for: node,
        rank: tile.rank,
        colorScheme: colorScheme
      )

      drawTileBody(
        tile: tile,
        tint: tint,
        isHovered: isHovered,
        isSelected: isSelected,
        isQueued: isQueued,
        in: &context
      )
      drawTileLabels(tile: tile, in: &context)
    }
  }

  /// 绘制单个矩形树图图块的渐变填充与浅深色均清晰可见的保护/入队/选中描边。
  private func drawTileBody(
    tile: TreemapTile,
    tint: Color,
    isHovered: Bool,
    isSelected: Bool,
    isQueued: Bool,
    in context: inout GraphicsContext
  ) {
    let corner = min(10, min(tile.rect.width, tile.rect.height) * 0.28)
    let path = Path(roundedRect: tile.rect, cornerRadius: corner)
    let isProtected = tile.node.isProtected
    let baseAlpha: Double =
      isProtected
      ? (colorScheme == .dark ? 0.34 : 0.36)
      : ((isHovered || isSelected) ? 0.90 : (colorScheme == .dark ? 0.68 : 0.78))

    context.fill(
      path,
      with: .linearGradient(
        Gradient(colors: [
          tint.opacity(min(baseAlpha + 0.10, 0.96)),
          tint.opacity(max(baseAlpha - 0.10, 0.24)),
        ]),
        startPoint: CGPoint(x: tile.rect.minX, y: tile.rect.minY),
        endPoint: CGPoint(x: tile.rect.maxX, y: tile.rect.maxY)
      )
    )

    if isProtected {
      context.stroke(
        path,
        with: .color(Theme.detail.opacity(0.65)),
        style: StrokeStyle(lineWidth: 1.2, dash: [4, 3])
      )
    } else if isQueued {
      context.stroke(path, with: .color(Theme.dangerCoral), lineWidth: 2.2)
    } else if isHovered || isSelected {
      let outerStroke: Color =
        colorScheme == .dark ? Color.white.opacity(0.95) : Theme.ink.opacity(0.85)
      context.stroke(path, with: .color(outerStroke), lineWidth: 2.2)
      let innerPath = Path(
        roundedRect: tile.rect.insetBy(dx: 1.5, dy: 1.5),
        cornerRadius: max(corner - 1.5, 1)
      )
      context.stroke(innerPath, with: .color(Color.white.opacity(0.75)), lineWidth: 1.0)
    } else {
      context.stroke(path, with: .color(Color.white.opacity(0.24)), lineWidth: 0.8)
    }
  }

  /// 按图块可用宽高自适应绘制名称与字节大小并严格裁剪在图块内部。
  private func drawTileLabels(tile: TreemapTile, in context: inout GraphicsContext) {
    let rect = tile.rect
    guard rect.width >= 52 && rect.height >= 24 else { return }

    let textColor: Color =
      tile.node.isProtected
      ? (colorScheme == .dark ? Color.white.opacity(0.76) : Color.black.opacity(0.68))
      : Color.white
    let sizeText = SpaceLensFormatting.formatBytes(tile.node.sizeBytes)

    var clipped = context
    clipped.clip(to: Path(rect.insetBy(dx: 6, dy: 4)))

    if rect.width >= 76 && rect.height >= 42 {
      let maxChars = max(Int((rect.width - 16) / 7.2), 5)
      let name = SpaceLensFormatting.truncateTitle(tile.node.displayTitle, maxChars: maxChars)
      let prefix = tile.node.isProtected ? "🔒 " : ""
      let resolvedName = clipped.resolve(
        Text("\(prefix)\(name)")
          .font(.system(size: 11.5, weight: .semibold))
          .foregroundStyle(textColor)
      )
      let resolvedSize = clipped.resolve(
        Text(sizeText)
          .font(.system(size: 10.5, weight: .medium).monospacedDigit())
          .foregroundStyle(textColor.opacity(0.86))
      )
      clipped.draw(
        resolvedName,
        at: CGPoint(x: rect.minX + 8, y: rect.minY + 8),
        anchor: .topLeading
      )
      clipped.draw(
        resolvedSize,
        at: CGPoint(x: rect.minX + 8, y: rect.minY + 24),
        anchor: .topLeading
      )
    } else {
      let resolvedSize = clipped.resolve(
        Text(sizeText)
          .font(.system(size: 10, weight: .semibold).monospacedDigit())
          .foregroundStyle(textColor)
      )
      clipped.draw(resolvedSize, at: CGPoint(x: rect.midX, y: rect.midY), anchor: .center)
    }
  }

  /// 处理矩形树图画布上的连续悬停坐标并更新焦点节点状态。
  private func handleHover(phase: HoverPhase, tiles: [TreemapTile]) {
    switch phase {
    case .active(let location):
      let hitID = SpaceLensLayoutEngine.hitTestTile(at: location, in: tiles)?.id
      if store.hoveredNodeID != hitID {
        store.hoveredNodeID = hitID
      }
    case .ended:
      if store.hoveredNodeID != nil {
        store.hoveredNodeID = nil
      }
    }
  }
}
