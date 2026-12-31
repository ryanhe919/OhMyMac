// 提供不占用布局宽度的悬浮式自定义纵向滚动容器，隔离滚动指标观测以避免滚动期重绘主内容树。

import Observation
import SwiftUI

/// 记录滚动容器当前的纵向偏移、内容高度与可视视口高度。
private struct OverlayScrollMetrics: Equatable, Sendable {
  let offsetY: CGFloat
  let contentHeight: CGFloat
  let viewportHeight: CGFloat

  static let zero = Self(offsetY: 0, contentHeight: 0, viewportHeight: 0)  // 初始零值滚动指标

  var isScrollable: Bool {
    contentHeight > viewportHeight + 1.0 && viewportHeight > 0
  }

  var scrollableDistance: CGFloat {
    max(contentHeight - viewportHeight, 1.0)
  }

  var progress: CGFloat {
    min(max(offsetY / scrollableDistance, 0.0), 1.0)
  }
}

/// 隔离悬浮滚动条动态指标与显隐定时器的可观测状态，避免滚动帧触发外层内容树失效重绘。
@MainActor
@Observable
private final class OverlayScrollIndicatorState {
  var metrics: OverlayScrollMetrics = .zero
  var isIndicatorVisible = false
  var isHoveringTrack = false
  var isDraggingThumb = false
  @ObservationIgnored var dragStartOffsetY: CGFloat?
  @ObservationIgnored private var hideDeadline: ContinuousClock.Instant?
  @ObservationIgnored private var hideTask: Task<Void, Never>?

  /// 响应滚动几何变化，按 0.5pt 量化避免无效状态写回，并在无任务抖动前提下延后自动隐藏。
  func handleGeometryChange(
    oldValue: OverlayScrollMetrics,
    newValue: OverlayScrollMetrics,
    reduceMotion: Bool
  ) {
    let offsetChanged = abs(newValue.offsetY - oldValue.offsetY) > 0.5
    if abs(newValue.offsetY - metrics.offsetY) >= 0.5
      || abs(newValue.contentHeight - metrics.contentHeight) >= 0.5
      || abs(newValue.viewportHeight - metrics.viewportHeight) >= 0.5
    {
      metrics = newValue
    }
    if !newValue.isScrollable {
      cancelHideLoop()
      if isIndicatorVisible {
        withAnimation(reduceMotion ? nil : .easeOut(duration: 0.2)) {
          isIndicatorVisible = false
        }
      }
    } else if offsetChanged {
      revealTemporarily(reduceMotion: reduceMotion)
    }
  }

  /// 临时显示悬浮滑块并刷新单一自动隐藏截止时间（零逐帧任务取消与重建）。
  func revealTemporarily(reduceMotion: Bool) {
    if !isIndicatorVisible {
      withAnimation(reduceMotion ? nil : .easeOut(duration: 0.14)) {
        isIndicatorVisible = true
      }
    }
    scheduleAutoHide(reduceMotion: reduceMotion)
  }

  /// 延后单一后台等待循环的自动隐藏截止时间，避免 60–120Hz 滚动期间频繁创建 Task。
  func scheduleAutoHide(reduceMotion: Bool) {
    hideDeadline = ContinuousClock.now + .milliseconds(850)
    guard hideTask == nil else { return }
    hideTask = Task { @MainActor [weak self] in
      while let self, let deadline = self.hideDeadline {
        let now = ContinuousClock.now
        if now < deadline {
          try? await Task.sleep(for: deadline - now)
          if Task.isCancelled { break }
          continue
        }
        self.hideDeadline = nil
        if !self.isHoveringTrack && !self.isDraggingThumb {
          withAnimation(reduceMotion ? nil : .easeOut(duration: 0.28)) {
            self.isIndicatorVisible = false
          }
        }
        break
      }
      self?.hideTask = nil
    }
  }

  /// 立即取消在途隐藏等待循环并清空截止时间。
  func cancelHideLoop() {
    hideDeadline = nil
    hideTask?.cancel()
    hideTask = nil
  }
}

/// 隐藏系统滚动条槽位并以隔离观测的悬浮滑块支持滚动指示与拖拽定位的纵向滚动容器。
public struct OhMyMacScrollView<Content: View>: View {
  private let trailingInset: CGFloat
  private let verticalTrackInset: CGFloat
  private let forceVisibleForPreview: Bool
  private let content: Content

  @State private var indicatorState = OverlayScrollIndicatorState()
  @State private var scrollPosition = ScrollPosition(idType: Never.self)
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  /// 初始化自定义悬浮滚动条容器及其边距与预览显示配置。
  public init(
    trailingInset: CGFloat = 3,
    verticalTrackInset: CGFloat = 6,
    forceVisibleForPreview: Bool = false,
    @ViewBuilder content: () -> Content
  ) {
    self.trailingInset = trailingInset
    self.verticalTrackInset = verticalTrackInset
    self.forceVisibleForPreview = forceVisibleForPreview
    self.content = content()
  }

  public var body: some View {
    ScrollView(.vertical) {
      content
    }
    .scrollIndicators(.never, axes: .vertical)
    .scrollPosition($scrollPosition)
    .ohMyMacSoftScrollEdge()
    .onScrollGeometryChange(for: OverlayScrollMetrics.self) { geometry in
      OverlayScrollMetrics(
        offsetY: ((geometry.contentOffset.y + geometry.contentInsets.top) * 2).rounded() / 2,
        contentHeight: geometry.contentSize.height.rounded(),
        viewportHeight: geometry.visibleRect.height.rounded()
      )
    } action: { oldValue, newValue in
      indicatorState.handleGeometryChange(
        oldValue: oldValue,
        newValue: newValue,
        reduceMotion: reduceMotion
      )
    }
    .overlay(alignment: .trailing) {
      OverlayScrollbarTrackView(
        state: indicatorState,
        scrollPosition: $scrollPosition,
        trailingInset: trailingInset,
        verticalTrackInset: verticalTrackInset,
        forceVisibleForPreview: forceVisibleForPreview
      )
    }
    .onDisappear {
      indicatorState.cancelHideLoop()
    }
  }
}

/// 仅订阅滚动指标状态的独立悬浮滑块视图，防止滚动帧触发主内容树重新求值。
private struct OverlayScrollbarTrackView: View {
  let state: OverlayScrollIndicatorState
  @Binding var scrollPosition: ScrollPosition
  let trailingInset: CGFloat
  let verticalTrackInset: CGFloat
  let forceVisibleForPreview: Bool

  @Environment(\.colorScheme) private var colorScheme
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  private var shouldShowThumb: Bool {
    if forceVisibleForPreview {
      return true
    }
    return state.metrics.isScrollable
      && (state.isIndicatorVisible || state.isHoveringTrack || state.isDraggingThumb)
  }

  var body: some View {
    let metrics = state.metrics
    if metrics.isScrollable || forceVisibleForPreview {
      GeometryReader { proxy in
        let trackHeight = max(proxy.size.height - verticalTrackInset * 2, 0)
        let visibleRatio: CGFloat = {
          if metrics.isScrollable {
            return min(max(metrics.viewportHeight / max(metrics.contentHeight, 1), 0.08), 1.0)
          }
          return 0.36
        }()
        let thumbHeight = max(32, min(trackHeight * visibleRatio, trackHeight))
        let maxThumbTravel = max(trackHeight - thumbHeight, 0)
        let thumbOffsetY = (metrics.isScrollable ? metrics.progress : 0.12) * maxThumbTravel
        let thumbWidth: CGFloat = (state.isHoveringTrack || state.isDraggingThumb) ? 7.5 : 5.5

        ZStack(alignment: .topTrailing) {
          if state.isHoveringTrack || state.isDraggingThumb {
            Capsule()
              .fill(Color.primary.opacity(colorScheme == .dark ? 0.09 : 0.06))
              .frame(width: 9, height: trackHeight)
              .padding(.top, verticalTrackInset)
              .padding(.trailing, trailingInset)
              .transition(.opacity)
          }

          Capsule()
            .fill(
              colorScheme == .dark
                ? Color.white.opacity(
                  state.isDraggingThumb ? 0.58 : (state.isHoveringTrack ? 0.44 : 0.30))
                : Color.black.opacity(
                  state.isDraggingThumb ? 0.44 : (state.isHoveringTrack ? 0.34 : 0.24))
            )
            .overlay {
              Capsule()
                .strokeBorder(
                  Color.white.opacity(colorScheme == .dark ? 0.18 : 0.35),
                  lineWidth: 0.5
                )
            }
            .frame(width: thumbWidth, height: thumbHeight)
            .padding(
              .trailing,
              trailingInset + ((state.isHoveringTrack || state.isDraggingThumb) ? 0.75 : 1.5)
            )
            .offset(y: verticalTrackInset + thumbOffsetY)
            .opacity(shouldShowThumb ? 1.0 : 0.0)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: state.isHoveringTrack)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: state.isDraggingThumb)
            .animation(reduceMotion ? nil : .easeOut(duration: 0.24), value: shouldShowThumb)
        }
        .frame(width: 14, height: proxy.size.height, alignment: .topTrailing)
        .contentShape(Rectangle())
        .onHover { hovering in
          state.isHoveringTrack = hovering
          if hovering {
            state.cancelHideLoop()
            if state.metrics.isScrollable {
              state.isIndicatorVisible = true
            }
          } else if !state.isDraggingThumb {
            state.scheduleAutoHide(reduceMotion: reduceMotion)
          }
        }
        .gesture(
          DragGesture(minimumDistance: 0)
            .onChanged { value in
              let currentMetrics = state.metrics
              guard currentMetrics.isScrollable, maxThumbTravel > 0 else { return }
              state.cancelHideLoop()
              if state.dragStartOffsetY == nil {
                state.dragStartOffsetY = currentMetrics.offsetY
                state.isDraggingThumb = true
              }
              let deltaFraction = value.translation.height / maxThumbTravel
              let baseOffset = state.dragStartOffsetY ?? currentMetrics.offsetY
              let targetOffset = min(
                max(baseOffset + deltaFraction * currentMetrics.scrollableDistance, 0),
                currentMetrics.scrollableDistance
              )
              scrollPosition.scrollTo(y: targetOffset)
            }
            .onEnded { _ in
              state.dragStartOffsetY = nil
              state.isDraggingThumb = false
              state.scheduleAutoHide(reduceMotion: reduceMotion)
            }
        )
      }
      .frame(width: 14)
    }
  }
}
