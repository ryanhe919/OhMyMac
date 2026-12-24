// 提供桌面端工具栏、分组容器、信息行、分割线、节标题与页面容器修饰器。

import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示带主标题与右侧操作区的标准桌面端顶部工具栏。
public struct MacToolbar<Content: View>: View {
  let title: String
  let content: Content
  @Environment(\.macLayout) private var layout

  /// 初始化桌面端工具栏标题与附加操作区内容。
  public init(_ title: String, @ViewBuilder content: () -> Content) {
    self.title = title
    self.content = content()
  }

  public var body: some View {
    HStack(spacing: 12) {
      Text(title)
        .font(.system(size: 21, weight: .semibold))
        .accessibilityAddTraits(.isHeader)
        .fixedSize()
      content
    }
    .frame(height: layout.header)
  }
}

/// 承载结构化列表或详情内容的半透明玻璃质感分组容器。
public struct MacGroup<Content: View>: View {
  @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
  @Environment(\.colorScheme) private var colorScheme
  let cornerRadius: CGFloat
  let horizontalPadding: CGFloat
  let content: Content

  /// 初始化分组容器的圆角、水平内边距与子视图内容。
  public init(
    cornerRadius: CGFloat = 18, horizontalPadding: CGFloat = 17, @ViewBuilder content: () -> Content
  ) {
    self.cornerRadius = cornerRadius
    self.horizontalPadding = horizontalPadding
    self.content = content()
  }

  public var body: some View {
    let shape = RoundedRectangle(cornerRadius: cornerRadius, style: .continuous)
    VStack(spacing: 0) { content }
      .frame(maxWidth: .infinity)
      .padding(.horizontal, horizontalPadding)
      .background {
        if reduceTransparency {
          shape.fill(Theme.paper)
        } else {
          ZStack {
            shape.fill(.ultraThinMaterial)
            shape.fill(
              colorScheme == .dark
                ? Color.white.opacity(0.035)
                : Color.white.opacity(0.58)
            )
          }
        }
      }
      .overlay {
        if reduceTransparency {
          shape.strokeBorder(Theme.edge, lineWidth: 0.8)
            .allowsHitTesting(false)
        } else {
          ZStack {
            shape.strokeBorder(
              LinearGradient(
                colors: colorScheme == .dark
                  ? [Color.white.opacity(0.22), Color.white.opacity(0.07)]
                  : [Color.black.opacity(0.06), Color.black.opacity(0.11)],
                startPoint: .top,
                endPoint: .bottom
              ),
              lineWidth: 0.75
            )
            shape.inset(by: 0.75).strokeBorder(
              LinearGradient(
                colors: colorScheme == .dark
                  ? [Color.white.opacity(0.10), Color.clear]
                  : [Color.white.opacity(0.90), Color.white.opacity(0.18)],
                startPoint: .top,
                endPoint: .bottom
              ),
              lineWidth: 0.75
            )
          }
          .allowsHitTesting(false)
        }
      }
  }
}

/// 展示左右对齐键值对并支持文本复制的标准信息行。
public struct MacInfoRow: View {
  let title: String
  let value: String
  let technical: Bool
  @Environment(\.macLayout) private var layout

  /// 初始化信息行的标题、展示值及是否使用等宽技术字体。
  public init(_ title: String, _ value: String, technical: Bool = false) {
    self.title = title
    self.value = value
    self.technical = technical
  }

  public var body: some View {
    HStack(spacing: 10) {
      Text(title).foregroundStyle(Theme.detail).fixedSize()
      Spacer(minLength: 0)
      Text(value)
        .font(
          technical ? .system(size: 12.5, design: .monospaced) : .system(size: 13, weight: .medium)
        )
        .multilineTextAlignment(.trailing)
        .textSelection(.enabled)
        .help(value)
    }
    .frame(minHeight: layout.short ? 36 : 42)
  }
}

/// 渲染分组内部用于区隔内容的细水平分割线。
public struct MacRule: View {
  /// 初始化水平分割线视图。
  public init() {}

  public var body: some View {
    Rectangle().fill(Theme.line).frame(height: 0.75).accessibilityHidden(true)
  }
}

/// 展示带无障碍标题语义的小节标题文本。
public struct MacSectionTitle: View {
  let title: String

  /// 使用指定文案初始化小节标题视图。
  public init(_ title: String) { self.title = title }

  public var body: some View {
    Text(title)
      .font(.system(size: 14, weight: .semibold))
      .accessibilityAddTraits(.isHeader)
  }
}

extension View {
  /// 为页面主体内容应用标准最大宽度与居中布局约束。
  public func macPageContent() -> some View {
    self.frame(maxWidth: 740, alignment: .leading)
      .padding(.vertical, 7)
      .frame(maxWidth: .infinity)
  }

  /// 为弹窗表单应用统一字体、底色与大圆角容器样式。
  public func macSheetSurface() -> some View {
    self.font(.system(size: 13))
      .foregroundStyle(Theme.ink)
      .background(Theme.panel, in: RoundedRectangle(cornerRadius: 26, style: .continuous))
      .presentationCornerRadius(26)
  }
}
