// 渲染智能养护与活动概览共用的 Mac 健康评分环形仪表与等级徽章组件。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 展示 0 至 100 分环形进度条与健康评级标签的玻璃质感仪表视图。
public struct SmartCareHealthRingView: View {
  private let healthScore: MacHealthScore
  private let diameter: CGFloat

  /// 使用健康评分数据与期望直径初始化环形仪表视图。
  public init(healthScore: MacHealthScore, diameter: CGFloat = 104) {
    self.healthScore = healthScore
    self.diameter = diameter
  }

  private var progress: CGFloat {
    CGFloat(min(healthScore.score, 100)) / 100.0
  }

  private var accent: Color {
    SmartCareFormatting.gradeTint(healthScore.grade)
  }

  public var body: some View {
    ZStack {
      Circle()
        .stroke(Theme.field, lineWidth: max(7, diameter * 0.085))

      Circle()
        .trim(from: 0, to: progress)
        .stroke(
          AngularGradient(
            colors: [accent.opacity(0.65), accent],
            center: .center
          ),
          style: StrokeStyle(
            lineWidth: max(7, diameter * 0.085),
            lineCap: .round
          )
        )
        .rotationEffect(.degrees(-90))

      VStack(spacing: 1) {
        Text("\(healthScore.score)")
          .font(.system(size: diameter * 0.29, weight: .bold, design: .rounded))
          .monospacedDigit()
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("smartCare.score.unit"))
          .font(.system(size: max(9.5, diameter * 0.10), weight: .medium))
          .foregroundStyle(Theme.detail)
        Text(healthScore.grade.displayName)
          .font(.system(size: max(9.5, diameter * 0.105), weight: .semibold))
          .foregroundStyle(accent)
          .padding(.top, 1)
      }
    }
    .frame(width: diameter, height: diameter)
    .accessibilityElement(children: .ignore)
    .accessibilityLabel(L10n.tr("smartCare.score.label"))
    .accessibilityValue("\(healthScore.score) \(healthScore.grade.displayName)")
  }
}
