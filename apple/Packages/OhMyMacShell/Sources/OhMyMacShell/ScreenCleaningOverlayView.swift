// 屏幕清洁模式多显示器防反光暗幕全屏视图，呈现倒计时、长按 Esc 进度环与锁定状态。

import Observation
import OhMyMacCore
import SwiftUI

/// 供全屏防反光蒙层窗口共享观测的实时会话状态模型。
@Observable
@MainActor
final class ScreenCleaningOverlayModel {
  var snapshot: ScreenCleaningSessionSnapshot

  /// 使用初始屏幕清洁会话快照初始化蒙层观测模型。
  init(snapshot: ScreenCleaningSessionSnapshot) {
    self.snapshot = snapshot
  }
}

/// 绑定共享观测模型以实现零重建平滑刷新的蒙层宿主视图。
struct ScreenCleaningOverlayHostView: View {
  let model: ScreenCleaningOverlayModel

  var body: some View {
    ScreenCleaningOverlayView(snapshot: model.snapshot)
  }
}

/// 高对比防反光暗黑全屏蒙层视图，帮助清晰识别屏幕灰尘并实时展示倒计时与长按 Esc 解锁进度。
public struct ScreenCleaningOverlayView: View {
  private static let matteBaseColor = Color(  // 防反光哑光深黑基底色 #07090D
    red: 0.027,
    green: 0.035,
    blue: 0.051
  )
  private static let matteRadialCoreColor = Color(  // 中央径向暗蓝玻璃光泽色
    red: 0.075,
    green: 0.106,
    blue: 0.165
  )
  private static let cardFillColor = Color(  // 中央状态卡片哑光玻璃底色
    red: 0.067,
    green: 0.086,
    blue: 0.125
  )
  private static let primaryInkColor = Color(  // 暗幕高对比主文本前景色
    red: 0.957,
    green: 0.973,
    blue: 0.996
  )
  private static let secondaryInkColor = Color(  // 暗幕次级提示文本色
    red: 0.620,
    green: 0.686,
    blue: 0.780
  )
  private static let skyAccentColor = Color(  // 解锁进度环起始冰蓝色
    red: 0.220,
    green: 0.741,
    blue: 0.973
  )
  private static let emeraldAccentColor = Color(  // 解锁进度环完成翠绿色
    red: 0.204,
    green: 0.827,
    blue: 0.600
  )
  private static let ringDiameter: CGFloat = 192  // 中央倒计时与长按解锁圆环直径
  private static let ringLineWidth: CGFloat = 7  // 圆环轨道与进度弧线宽

  public let snapshot: ScreenCleaningSessionSnapshot
  @Environment(\.accessibilityReduceMotion) private var reduceMotion

  /// 使用指定实时会话快照初始化防反光全屏蒙层视图。
  public init(snapshot: ScreenCleaningSessionSnapshot) {
    self.snapshot = snapshot
  }

  public var body: some View {
    ZStack {
      antiGlareBackdrop
      hudCard
        .padding(32)
    }
    .frame(maxWidth: .infinity, maxHeight: .infinity)
    .ignoresSafeArea()
    .environment(\.colorScheme, .dark)
  }

  private var antiGlareBackdrop: some View {
    ZStack {
      Self.matteBaseColor
      RadialGradient(
        colors: [
          Self.matteRadialCoreColor.opacity(0.62),
          Self.matteBaseColor.opacity(0.95),
          Self.matteBaseColor,
        ],
        center: .center,
        startRadius: 24,
        endRadius: 460
      )
    }
    .ignoresSafeArea()
  }

  private var hudCard: some View {
    VStack(spacing: 24) {
      headerSection
      countdownRingSection
      escapeHoldSection
      metadataStrip
      Text(L10n.tr("screenCleaning.overlay.failsafeCaption"))
        .font(.system(size: 11.5, weight: .medium))
        .foregroundStyle(Self.secondaryInkColor.opacity(0.75))
        .multilineTextAlignment(.center)
    }
    .padding(.horizontal, 36)
    .padding(.vertical, 32)
    .frame(maxWidth: 460)
    .background {
      RoundedRectangle(cornerRadius: 28, style: .continuous)
        .fill(Self.cardFillColor.opacity(0.84))
        .overlay {
          RoundedRectangle(cornerRadius: 28, style: .continuous)
            .strokeBorder(
              LinearGradient(
                colors: [
                  Color.white.opacity(0.18),
                  Color.white.opacity(0.05),
                ],
                startPoint: .top,
                endPoint: .bottom
              ),
              lineWidth: 1
            )
        }
        .shadow(color: Color.black.opacity(0.60), radius: 36, y: 16)
    }
  }

  private var headerSection: some View {
    VStack(spacing: 10) {
      ZStack {
        Circle()
          .fill(Self.skyAccentColor.opacity(0.14))
          .frame(width: 52, height: 52)
          .overlay {
            Circle().strokeBorder(Self.skyAccentColor.opacity(0.32), lineWidth: 1)
          }
        Image(systemName: "sparkles")
          .font(.system(size: 22, weight: .semibold))
          .foregroundStyle(Self.skyAccentColor)
      }
      .accessibilityHidden(true)

      VStack(spacing: 5) {
        Text(L10n.tr("screenCleaning.overlay.title"))
          .font(.system(size: 21, weight: .semibold, design: .rounded))
          .foregroundStyle(Self.primaryInkColor)
          .multilineTextAlignment(.center)

        Text(L10n.tr("screenCleaning.overlay.subtitle"))
          .font(.system(size: 13))
          .foregroundStyle(Self.secondaryInkColor)
          .multilineTextAlignment(.center)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var countdownRingSection: some View {
    let progress = snapshot.escapeHoldProgress
    let isHolding = progress > 0.001
    let ringGradient = AngularGradient(
      colors: [Self.skyAccentColor, Self.emeraldAccentColor, Self.skyAccentColor],
      center: .center
    )

    return ZStack {
      Circle()
        .stroke(Color.white.opacity(0.11), lineWidth: Self.ringLineWidth)

      Circle()
        .trim(from: 0, to: progress)
        .stroke(
          ringGradient,
          style: StrokeStyle(lineWidth: Self.ringLineWidth, lineCap: .round)
        )
        .rotationEffect(.degrees(-90))
        .opacity(isHolding ? 1.0 : 0.0)
        .shadow(
          color: isHolding ? Self.skyAccentColor.opacity(0.55) : .clear,
          radius: 10
        )
        .animation(reduceMotion ? nil : .linear(duration: 0.05), value: progress)

      VStack(spacing: 6) {
        Text(snapshot.formattedRemainingTime)
          .font(.system(size: 52, weight: .semibold, design: .monospaced))
          .monospacedDigit()
          .foregroundStyle(Self.primaryInkColor)
          .contentTransition(.numericText())

        Text(
          isHolding
            ? L10n.tr("screenCleaning.overlay.unlocking", snapshot.escapeHoldPercent)
            : L10n.tr("screenCleaning.overlay.remaining")
        )
        .font(.system(size: 12.5, weight: .semibold))
        .monospacedDigit()
        .foregroundStyle(isHolding ? Self.emeraldAccentColor : Self.secondaryInkColor)
      }
    }
    .frame(width: Self.ringDiameter, height: Self.ringDiameter)
  }

  private var escapeHoldSection: some View {
    let progress = snapshot.escapeHoldProgress
    let isHolding = progress > 0.001

    return VStack(spacing: 10) {
      HStack(spacing: 9) {
        Text("Esc")
          .font(.system(size: 12, weight: .bold, design: .monospaced))
          .foregroundStyle(isHolding ? Self.matteBaseColor : Self.primaryInkColor)
          .padding(.horizontal, 9)
          .padding(.vertical, 4)
          .background(
            isHolding ? Self.emeraldAccentColor : Color.white.opacity(0.12),
            in: RoundedRectangle(cornerRadius: 6, style: .continuous)
          )
          .overlay {
            RoundedRectangle(cornerRadius: 6, style: .continuous)
              .strokeBorder(Color.white.opacity(isHolding ? 0.0 : 0.24), lineWidth: 0.8)
          }

        Text(L10n.tr("screenCleaning.overlay.holdEscHint"))
          .font(.system(size: 13.5, weight: .medium))
          .foregroundStyle(Self.primaryInkColor.opacity(0.92))
      }

      GeometryReader { proxy in
        ZStack(alignment: .leading) {
          Capsule()
            .fill(Color.white.opacity(0.12))
          Capsule()
            .fill(
              LinearGradient(
                colors: [Self.skyAccentColor, Self.emeraldAccentColor],
                startPoint: .leading,
                endPoint: .trailing
              )
            )
            .frame(width: max(0, proxy.size.width * progress))
            .opacity(isHolding ? 1.0 : 0.0)
            .animation(reduceMotion ? nil : .linear(duration: 0.05), value: progress)
        }
      }
      .frame(width: 280, height: 5)
    }
    .padding(.horizontal, 18)
    .padding(.vertical, 13)
    .background(
      Color.white.opacity(0.05), in: RoundedRectangle(cornerRadius: 14, style: .continuous)
    )
    .overlay {
      RoundedRectangle(cornerRadius: 14, style: .continuous)
        .strokeBorder(
          isHolding ? Self.emeraldAccentColor.opacity(0.45) : Color.white.opacity(0.09),
          lineWidth: 0.85
        )
    }
  }

  private var metadataStrip: some View {
    HStack(spacing: 10) {
      metadataPill(
        symbol: "display",
        text: L10n.tr("screenCleaning.overlay.displaysLocked", snapshot.displayCount),
        tint: Self.skyAccentColor
      )
      if snapshot.isEventTapActive {
        metadataPill(
          symbol: "lock.shield.fill",
          text: L10n.tr("screenCleaning.overlay.inputLocked"),
          tint: Self.emeraldAccentColor
        )
      }
    }
  }

  /// 渲染暗幕底部用于标识显示器锁定数量与拦截状态的胶囊标签。
  private func metadataPill(symbol: String, text: String, tint: Color) -> some View {
    HStack(spacing: 6) {
      Image(systemName: symbol)
        .font(.system(size: 11.5, weight: .semibold))
        .foregroundStyle(tint)
      Text(text)
        .font(.system(size: 12, weight: .medium))
        .foregroundStyle(Self.primaryInkColor.opacity(0.88))
        .monospacedDigit()
    }
    .padding(.horizontal, 12)
    .padding(.vertical, 6)
    .background(Color.white.opacity(0.07), in: Capsule())
    .overlay {
      Capsule().strokeBorder(Color.white.opacity(0.11), lineWidth: 0.7)
    }
  }
}
