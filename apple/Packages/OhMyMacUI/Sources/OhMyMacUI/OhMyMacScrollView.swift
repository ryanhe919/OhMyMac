import SwiftUI

/// Scroll metrics tracked via macOS 15+ `onScrollGeometryChange`.
private struct OverlayScrollMetrics: Equatable, Sendable {
    let offsetY: CGFloat
    let contentHeight: CGFloat
    let viewportHeight: CGFloat

    static let zero = OverlayScrollMetrics(offsetY: 0, contentHeight: 0, viewportHeight: 0)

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

/// Vertical scroll container that NEVER reserves legacy scrollbar gutter width (0.0pt page squeeze),
/// hides the scrollbar at rest, reveals a sleek translucent floating thumb while scrolling,
/// fades out smoothly once scrolling finishes, and supports hover expansion & thumb dragging.
public struct OhMyMacScrollView<Content: View>: View {
    private let trailingInset: CGFloat
    private let verticalTrackInset: CGFloat
    private let forceVisibleForPreview: Bool
    private let content: Content

    @State private var metrics: OverlayScrollMetrics = .zero
    @State private var isIndicatorVisible = false
    @State private var isHoveringTrack = false
    @State private var isDraggingThumb = false
    @State private var dragStartOffsetY: CGFloat?
    @State private var hideTask: Task<Void, Never>?
    @State private var scrollPosition = ScrollPosition(idType: Never.self)
    @Environment(\.colorScheme) private var colorScheme
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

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
        // Always disable native macOS scrollbar gutter so external mice or "Always show scroll bars"
        // NEVER reserve ~15pt layout width or cause horizontal card squeeze/jitter.
        .scrollIndicators(.never, axes: .vertical)
        .scrollPosition($scrollPosition)
        .ohMyMacSoftScrollEdge()
        .onScrollGeometryChange(for: OverlayScrollMetrics.self) { geometry in
            OverlayScrollMetrics(
                offsetY: geometry.contentOffset.y + geometry.contentInsets.top,
                contentHeight: geometry.contentSize.height,
                viewportHeight: geometry.visibleRect.height
            )
        } action: { oldValue, newValue in
            let offsetChanged = abs(newValue.offsetY - oldValue.offsetY) > 0.5
            metrics = newValue

            if !newValue.isScrollable {
                hideTask?.cancel()
                if isIndicatorVisible {
                    withAnimation(reduceMotion ? nil : .easeOut(duration: 0.2)) {
                        isIndicatorVisible = false
                    }
                }
            } else if offsetChanged {
                revealTemporarily()
            }
        }
        .overlay(alignment: .trailing) {
            overlayScrollbar
        }
        .onDisappear {
            hideTask?.cancel()
        }
    }

    private var shouldShowThumb: Bool {
        if forceVisibleForPreview {
            return true
        }
        return metrics.isScrollable && (isIndicatorVisible || isHoveringTrack || isDraggingThumb)
    }

    @ViewBuilder
    private var overlayScrollbar: some View {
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
                let thumbWidth: CGFloat = (isHoveringTrack || isDraggingThumb) ? 7.5 : 5.5

                ZStack(alignment: .topTrailing) {
                    // Subtle hover track pill only when pointer actively interacts with scrollbar.
                    if isHoveringTrack || isDraggingThumb {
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
                                ? Color.white.opacity(isDraggingThumb ? 0.58 : (isHoveringTrack ? 0.44 : 0.30))
                                : Color.black.opacity(isDraggingThumb ? 0.44 : (isHoveringTrack ? 0.34 : 0.24))
                        )
                        .overlay {
                            Capsule()
                                .strokeBorder(
                                    Color.white.opacity(colorScheme == .dark ? 0.18 : 0.35),
                                    lineWidth: 0.5
                                )
                        }
                        .frame(width: thumbWidth, height: thumbHeight)
                        .padding(.trailing, trailingInset + ((isHoveringTrack || isDraggingThumb) ? 0.75 : 1.5))
                        .offset(y: verticalTrackInset + thumbOffsetY)
                        .opacity(shouldShowThumb ? 1.0 : 0.0)
                        .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: isHoveringTrack)
                        .animation(reduceMotion ? nil : .easeOut(duration: 0.16), value: isDraggingThumb)
                        .animation(reduceMotion ? nil : .easeOut(duration: 0.24), value: shouldShowThumb)
                }
                .frame(width: 14, height: proxy.size.height, alignment: .topTrailing)
                .contentShape(Rectangle())
                .onHover { hovering in
                    isHoveringTrack = hovering
                    if hovering {
                        hideTask?.cancel()
                        if metrics.isScrollable {
                            isIndicatorVisible = true
                        }
                    } else if !isDraggingThumb {
                        scheduleAutoHide()
                    }
                }
                .gesture(
                    DragGesture(minimumDistance: 0)
                        .onChanged { value in
                            guard metrics.isScrollable, maxThumbTravel > 0 else { return }
                            hideTask?.cancel()
                            if dragStartOffsetY == nil {
                                dragStartOffsetY = metrics.offsetY
                                isDraggingThumb = true
                            }
                            let deltaFraction = value.translation.height / maxThumbTravel
                            let baseOffset = dragStartOffsetY ?? metrics.offsetY
                            let targetOffset = min(
                                max(baseOffset + deltaFraction * metrics.scrollableDistance, 0),
                                metrics.scrollableDistance
                            )
                            scrollPosition.scrollTo(y: targetOffset)
                        }
                        .onEnded { _ in
                            dragStartOffsetY = nil
                            isDraggingThumb = false
                            scheduleAutoHide()
                        }
                )
            }
            .frame(width: 14)
        }
    }

    private func revealTemporarily() {
        hideTask?.cancel()
        if !isIndicatorVisible {
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.14)) {
                isIndicatorVisible = true
            }
        }
        scheduleAutoHide()
    }

    private func scheduleAutoHide() {
        hideTask?.cancel()
        hideTask = Task {
            try? await Task.sleep(for: .milliseconds(850))
            guard !Task.isCancelled, !isHoveringTrack, !isDraggingThumb else { return }
            withAnimation(reduceMotion ? nil : .easeOut(duration: 0.28)) {
                isIndicatorVisible = false
            }
        }
    }
}
