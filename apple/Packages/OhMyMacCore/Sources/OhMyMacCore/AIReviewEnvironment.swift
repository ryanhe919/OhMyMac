// 向 SwiftUI 视图树注入全局 AI 复核协调器与快捷配置打开动作环境值。

import SwiftUI

/// 封装从任意业务模块打开 AI 模型配置页或快捷接入弹窗的主线程回调动作。
public struct AIConfigActions: Sendable {
  public let openModelConfig: @MainActor @Sendable () -> Void
  public let openQuickSetup: @MainActor @Sendable () -> Void

  /// 初始化模型配置与快捷接入动作回调集合。
  public init(
    openModelConfig: @escaping @MainActor @Sendable () -> Void,
    openQuickSetup: @escaping @MainActor @Sendable () -> Void
  ) {
    self.openModelConfig = openModelConfig
    self.openQuickSetup = openQuickSetup
  }
}

extension EnvironmentValues {
  @Entry public var aiReviewCoordinator: AIReviewCoordinator?
  @Entry public var aiConfigActions: AIConfigActions?
}
