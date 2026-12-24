// 实现空间透镜确定性 Circle Packing 气泡图与 Squarified Treemap 矩形树图纯数学布局引擎。

import CoreGraphics
import Foundation
import OhMyMacCore

/// 描述经 Circle Packing 算法定位后的单个圆形气泡几何信息。
public struct PackedBubble: Identifiable, Equatable, Sendable {
  public let id: String
  public let node: SpaceLensNode
  public let center: CGPoint
  public let radius: CGFloat
  public let rank: Int

  /// 初始化单个气泡布局条目。
  public init(node: SpaceLensNode, center: CGPoint, radius: CGFloat, rank: Int) {
    self.id = node.id
    self.node = node
    self.center = center
    self.radius = radius
    self.rank = rank
  }

  /// 返回气泡外接正方形边界区域。
  public var boundingRect: CGRect {
    CGRect(x: center.x - radius, y: center.y - radius, width: radius * 2, height: radius * 2)
  }
}

/// 描述经 Squarified Treemap 算法切分后的单个矩形图块几何信息。
public struct TreemapTile: Identifiable, Equatable, Sendable {
  public let id: String
  public let node: SpaceLensNode
  public let rect: CGRect
  public let rank: Int

  /// 初始化单个矩形树图图块条目。
  public init(node: SpaceLensNode, rect: CGRect, rank: Int) {
    self.id = node.id
    self.node = node
    self.rect = rect
    self.rank = rank
  }
}

/// 内部保存未缩放坐标空间中的临时圆位置与半径。
private struct RawCircle {
  let index: Int
  var x: Double
  var y: Double
  let r: Double
}

/// 内部保存带归一化面积权重的树图待排布项。
private struct WeightedNode {
  let node: SpaceLensNode
  let rank: Int
  let area: Double
}

/// 提供确定性零重叠 Circle Packing 与 Squarified Treemap 几何计算及命中检测。
public enum SpaceLensLayoutEngine {
  private static let rawMaxRadius: Double = 100.0  // 未缩放气泡空间中的最大参考半径
  private static let rawMinRadius: Double = 18.0  // 未缩放气泡空间中的最小可见半径
  private static let rawBubbleGap: Double = 5.0  // 未缩放气泡之间的最小视觉间距
  private static let maxTangentAnchors: Int = 28  // 高密度节点时参与切点计算的近心圆上限
  private static let goldenAngle: Double = 2.399963229728653  // 螺旋兜底搜索采用的黄金角弧度
  private static let overlapTolerance: Double = 1e-4  // 浮点重叠校验容差

  /// 为当前层节点计算确定性、零重叠且完全位于画布边界内的圆形气泡布局。
  public static func packCircles(
    nodes: [SpaceLensNode],
    in bounds: CGRect,
    padding: CGFloat = 14
  ) -> [PackedBubble] {
    let usable = bounds.insetBy(dx: padding, dy: padding)
    guard !nodes.isEmpty, usable.width > 8, usable.height > 8 else {
      return []
    }

    let ordered = sortNodesDeterministically(nodes)
    let rawRadii = computeRawRadii(for: ordered)
    let placed = placeRawCircles(radii: rawRadii)
    return fitCirclesToBounds(ordered: ordered, placed: placed, usable: usable)
  }

  /// 在气泡列表中定位包含指定坐标点的最精确命中气泡。
  public static func hitTestBubble(
    at point: CGPoint,
    in bubbles: [PackedBubble]
  ) -> PackedBubble? {
    var bestMatch: PackedBubble?
    var bestDistanceSq = CGFloat.greatestFiniteMagnitude
    for bubble in bubbles {
      let dx = point.x - bubble.center.x
      let dy = point.y - bubble.center.y
      let distSq = dx * dx + dy * dy
      if distSq <= bubble.radius * bubble.radius && distSq < bestDistanceSq {
        bestDistanceSq = distSq
        bestMatch = bubble
      }
    }
    return bestMatch
  }

  /// 为当前层节点计算高长宽比质量的确定性 Squarified Treemap 矩形图块布局。
  public static func squarifiedTreemap(
    nodes: [SpaceLensNode],
    in bounds: CGRect,
    spacing: CGFloat = 4
  ) -> [TreemapTile] {
    guard !nodes.isEmpty, bounds.width > 4, bounds.height > 4 else {
      return []
    }
    let ordered = sortNodesDeterministically(nodes)
    let totalArea = Double(bounds.width * bounds.height)
    let weighted = buildWeightedNodes(ordered: ordered, totalArea: totalArea)

    var tiles: [TreemapTile] = []
    tiles.reserveCapacity(weighted.count)
    var remainingRect = bounds
    var cursor = 0

    while cursor < weighted.count && remainingRect.width > 0.5 && remainingRect.height > 0.5 {
      let shortSide = Double(min(remainingRect.width, remainingRect.height))
      var row: [WeightedNode] = [weighted[cursor]]
      var rowArea = weighted[cursor].area
      cursor += 1

      while cursor < weighted.count {
        let next = weighted[cursor]
        let currentWorst = worstAspectRatio(row: row, rowArea: rowArea, shortSide: shortSide)
        var extended = row
        extended.append(next)
        let nextWorst = worstAspectRatio(
          row: extended,
          rowArea: rowArea + next.area,
          shortSide: shortSide
        )
        if nextWorst <= currentWorst {
          row.append(next)
          rowArea += next.area
          cursor += 1
        } else {
          break
        }
      }

      remainingRect = layoutTreemapRow(
        row: row,
        rowArea: rowArea,
        in: remainingRect,
        spacing: spacing,
        into: &tiles
      )
    }

    return tiles
  }

  /// 在矩形树图图块列表中定位包含指定坐标点的命中图块。
  public static func hitTestTile(at point: CGPoint, in tiles: [TreemapTile]) -> TreemapTile? {
    tiles.first { $0.rect.contains(point) }
  }

  /// 按占用字节降序与稳定标识升序排列节点以确保每次渲染完全确定。
  private static func sortNodesDeterministically(_ nodes: [SpaceLensNode]) -> [SpaceLensNode] {
    nodes.sorted { lhs, rhs in
      if lhs.sizeBytes != rhs.sizeBytes {
        return lhs.sizeBytes > rhs.sizeBytes
      }
      return lhs.id < rhs.id
    }
  }

  /// 将节点字节大小映射为面积近似成比例且具备最小可点击尺寸的未缩放半径数组。
  private static func computeRawRadii(for ordered: [SpaceLensNode]) -> [Double] {
    let maxSize = Double(max(ordered.first?.sizeBytes ?? 1, 1))
    let minVisualSize = maxSize * 0.008
    let rawWeights = ordered.map { node in
      sqrt(max(Double(node.sizeBytes), minVisualSize))
    }
    let maxWeight = max(rawWeights.max() ?? 1.0, 1e-6)
    return rawWeights.map { weight in
      let scaled = (weight / maxWeight) * rawMaxRadius
      return max(scaled, rawMinRadius)
    }
  }

  /// 依次将未缩放圆紧密放置于原点附近，优先使用双圆外切位置并保证零重叠。
  private static func placeRawCircles(radii: [Double]) -> [RawCircle] {
    var placed: [RawCircle] = []
    placed.reserveCapacity(radii.count)

    for (idx, radius) in radii.enumerated() {
      if idx == 0 {
        placed.append(RawCircle(index: idx, x: 0, y: 0, r: radius))
      } else if idx == 1 {
        let first = placed[0]
        placed.append(RawCircle(index: idx, x: first.r + radius + rawBubbleGap, y: 0, r: radius))
      } else {
        let pos = findBestNonOverlappingPosition(radius: radius, placed: placed)
        placed.append(RawCircle(index: idx, x: pos.x, y: pos.y, r: radius))
      }
    }
    return placed
  }

  /// 枚举现有圆对的外切候选点并挑选距离原点最近且无碰撞的位置，必要时回退至螺旋搜索。
  private static func findBestNonOverlappingPosition(
    radius: Double,
    placed: [RawCircle]
  ) -> (x: Double, y: Double) {
    let anchors = selectAnchorCircles(from: placed)
    var bestPos: (x: Double, y: Double)?
    var bestDistSq = Double.greatestFiniteMagnitude

    for i in 0..<anchors.count {
      let a = anchors[i]
      for j in (i + 1)..<anchors.count {
        let b = anchors[j]
        let candidates = tangentCandidates(a: a, b: b, radius: radius)
        for cand in candidates {
          let distSq = cand.x * cand.x + cand.y * cand.y
          if distSq < bestDistSq && !overlapsAny(x: cand.x, y: cand.y, r: radius, placed: placed) {
            bestDistSq = distSq
            bestPos = cand
          }
        }
      }
    }

    if let bestPos {
      return bestPos
    }
    return spiralFallbackPosition(radius: radius, placed: placed)
  }

  /// 在高密度场景下选取距离中心最近的有界锚点圆集合以控制切点枚举复杂度。
  private static func selectAnchorCircles(from placed: [RawCircle]) -> [RawCircle] {
    guard placed.count > maxTangentAnchors else {
      return placed
    }
    let sortedByCenter = placed.sorted { lhs, rhs in
      (lhs.x * lhs.x + lhs.y * lhs.y) < (rhs.x * rhs.x + rhs.y * rhs.y)
    }
    return Array(sortedByCenter.prefix(maxTangentAnchors))
  }

  /// 计算同时外切于给定两圆且保持间隙的两个候选圆心坐标。
  private static func tangentCandidates(
    a: RawCircle,
    b: RawCircle,
    radius: Double
  ) -> [(x: Double, y: Double)] {
    let ra = a.r + radius + rawBubbleGap
    let rb = b.r + radius + rawBubbleGap
    let dx = b.x - a.x
    let dy = b.y - a.y
    let dSq = dx * dx + dy * dy
    let d = sqrt(dSq)
    guard d > 1e-6, d <= ra + rb, d >= abs(ra - rb) else {
      return []
    }
    let along = (ra * ra - rb * rb + dSq) / (2.0 * d)
    let hSq = max(0.0, ra * ra - along * along)
    let h = sqrt(hSq)
    let xm = a.x + along * dx / d
    let ym = a.y + along * dy / d
    let rx = -dy * (h / d)
    let ry = dx * (h / d)
    return [(xm + rx, ym + ry), (xm - rx, ym - ry)]
  }

  /// 检测给定候选圆是否与任何已放置圆存在间距不足或重叠冲突。
  private static func overlapsAny(
    x: Double,
    y: Double,
    r: Double,
    placed: [RawCircle]
  ) -> Bool {
    for other in placed {
      let dx = x - other.x
      let dy = y - other.y
      let minDist = r + other.r + rawBubbleGap - overlapTolerance
      if dx * dx + dy * dy < minDist * minDist {
        return true
      }
    }
    return false
  }

  /// 在极端几何退化场景下沿黄金角阿基米德螺旋搜索首个无碰撞圆心。
  private static func spiralFallbackPosition(
    radius: Double,
    placed: [RawCircle]
  ) -> (x: Double, y: Double) {
    let baseRadius = (placed.first?.r ?? rawMaxRadius) + radius + rawBubbleGap
    for step in 0..<2_000 {
      let angle = Double(step) * goldenAngle
      let dist = baseRadius + Double(step) * 3.5
      let x = cos(angle) * dist
      let y = sin(angle) * dist
      if !overlapsAny(x: x, y: y, r: radius, placed: placed) {
        return (x, y)
      }
    }
    let farX = placed.map { $0.x + $0.r }.max() ?? 0
    return (farX + radius + rawBubbleGap, 0)
  }

  /// 将未缩放圆群等比缩放并居中映射至目标画布安全区域内。
  private static func fitCirclesToBounds(
    ordered: [SpaceLensNode],
    placed: [RawCircle],
    usable: CGRect
  ) -> [PackedBubble] {
    var minX = Double.greatestFiniteMagnitude
    var maxX = -Double.greatestFiniteMagnitude
    var minY = Double.greatestFiniteMagnitude
    var maxY = -Double.greatestFiniteMagnitude

    for circle in placed {
      minX = min(minX, circle.x - circle.r)
      maxX = max(maxX, circle.x + circle.r)
      minY = min(minY, circle.y - circle.r)
      maxY = max(maxY, circle.y + circle.r)
    }

    let boxW = max(maxX - minX, 1e-6)
    let boxH = max(maxY - minY, 1e-6)
    let scale = min(Double(usable.width) / boxW, Double(usable.height) / boxH)
    let midX = (minX + maxX) * 0.5
    let midY = (minY + maxY) * 0.5

    return placed.map { circle in
      let cx = Double(usable.midX) + (circle.x - midX) * scale
      let cy = Double(usable.midY) + (circle.y - midY) * scale
      let r = max(circle.r * scale, 1.0)
      return PackedBubble(
        node: ordered[circle.index],
        center: CGPoint(x: cx, y: cy),
        radius: CGFloat(r),
        rank: circle.index
      )
    }
  }

  /// 将排序后的节点归一化为总和等于目标画布面积的树图权重列表。
  private static func buildWeightedNodes(
    ordered: [SpaceLensNode],
    totalArea: Double
  ) -> [WeightedNode] {
    let rawTotal = Double(max(ordered.reduce(UInt64(0)) { $0 &+ $1.sizeBytes }, 1))
    let floorWeight = rawTotal * 0.002
    let adjusted = ordered.map { max(Double($0.sizeBytes), floorWeight) }
    let adjustedSum = max(adjusted.reduce(0, +), 1e-6)
    return ordered.enumerated().map { idx, node in
      WeightedNode(
        node: node,
        rank: idx,
        area: (adjusted[idx] / adjustedSum) * totalArea
      )
    }
  }

  /// 计算当前树图行沿短边排布后的最差矩形长宽比。
  private static func worstAspectRatio(
    row: [WeightedNode],
    rowArea: Double,
    shortSide: Double
  ) -> Double {
    guard !row.isEmpty, rowArea > 0, shortSide > 0 else {
      return Double.greatestFiniteMagnitude
    }
    let sideSq = shortSide * shortSide
    let areaSq = rowArea * rowArea
    var worst = 0.0
    for item in row {
      let val = max(item.area, 1e-6)
      let ratio = max((sideSq * val) / areaSq, areaSq / (sideSq * val))
      worst = max(worst, ratio)
    }
    return worst
  }

  /// 将单行树图节点排布到剩余矩形的较短边并返回切分后的剩余画布区域。
  private static func layoutTreemapRow(
    row: [WeightedNode],
    rowArea: Double,
    in rect: CGRect,
    spacing: CGFloat,
    into tiles: inout [TreemapTile]
  ) -> CGRect {
    let halfGap = spacing * 0.5
    if rect.width >= rect.height {
      let stripWidth = min(CGFloat(rowArea / max(Double(rect.height), 1e-6)), rect.width)
      var yCursor = rect.minY
      for item in row {
        let h = min(CGFloat(item.area / max(Double(stripWidth), 1e-6)), rect.maxY - yCursor)
        let rawTile = CGRect(x: rect.minX, y: yCursor, width: stripWidth, height: max(h, 0))
        tiles.append(
          TreemapTile(
            node: item.node,
            rect: insetSafely(rawTile, by: halfGap),
            rank: item.rank
          )
        )
        yCursor += h
      }
      return CGRect(
        x: rect.minX + stripWidth,
        y: rect.minY,
        width: max(rect.width - stripWidth, 0),
        height: rect.height
      )
    }

    let stripHeight = min(CGFloat(rowArea / max(Double(rect.width), 1e-6)), rect.height)
    var xCursor = rect.minX
    for item in row {
      let w = min(CGFloat(item.area / max(Double(stripHeight), 1e-6)), rect.maxX - xCursor)
      let rawTile = CGRect(x: xCursor, y: rect.minY, width: max(w, 0), height: stripHeight)
      tiles.append(
        TreemapTile(
          node: item.node,
          rect: insetSafely(rawTile, by: halfGap),
          rank: item.rank
        )
      )
      xCursor += w
    }
    return CGRect(
      x: rect.minX,
      y: rect.minY + stripHeight,
      width: rect.width,
      height: max(rect.height - stripHeight, 0)
    )
  }

  /// 对矩形图块执行安全内缩，避免极小图块因负宽高而退化消失。
  private static func insetSafely(_ rect: CGRect, by inset: CGFloat) -> CGRect {
    let dx = min(inset, max(0, (rect.width - 1.0) * 0.5))
    let dy = min(inset, max(0, (rect.height - 1.0) * 0.5))
    return rect.insetBy(dx: dx, dy: dy)
  }
}
