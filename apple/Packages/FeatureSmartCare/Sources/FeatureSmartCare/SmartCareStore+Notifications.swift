// 管理智能养护应用内通知中心的未读计数、已读状态流转、扫描通知与清理结果通知。

import Foundation
import OhMyMacCore

extension SmartCareStore {
  /// 返回未读应用内通知条数。
  public var unreadNotificationCount: Int {
    notifications.filter { !$0.isRead }.count
  }

  /// 将指定唯一标识的应用内通知标记为已读。
  public func markNotificationRead(id: String) {
    guard let idx = notifications.firstIndex(where: { $0.id == id }) else { return }
    notifications[idx].isRead = true
  }

  /// 将通知中心内全部通知标记为已读状态。
  public func markAllNotificationsRead() {
    for idx in notifications.indices {
      notifications[idx].isRead = true
    }
  }

  /// 清空当前通知中心内的全部通知记录。
  public func clearNotifications() {
    notifications.removeAll()
  }

  /// 追加一条新通知至通知中心顶部并限制最大保留条数。
  public func appendNotification(_ notification: SmartCareNotification) {
    notifications.insert(notification, at: 0)
    if notifications.count > Self.maxNotificationCount {
      notifications.removeLast(notifications.count - Self.maxNotificationCount)
    }
  }

  /// 将单次扫描结果转化为对应的应用内通知条目。
  func appendScanNotifications(for report: SmartCareReport) {
    appendNotification(
      SmartCareNotification(
        title: L10n.tr("notifications.scanDone.title"),
        detail: L10n.tr(
          "notifications.scanDone.detail",
          Int(report.healthScore.score),
          Int(report.totalIssueCount),
          SmartCareFormatting.formatBytes(report.totalReclaimableBytes)
        ),
        category: report.healthScore.grade == .needsAttention ? .healthAlert : .scanCompleted,
        targetSection: "smart_care"
      )
    )
    if let updateCard = report.cards.first(where: { $0.dimension == .update }),
      updateCard.issueCount > 0
    {
      appendNotification(
        SmartCareNotification(
          title: L10n.tr("notifications.updatesFound.title", Int(updateCard.issueCount)),
          detail: L10n.tr("notifications.updatesFound.detail"),
          category: .updatesFound,
          targetSection: "software"
        )
      )
    }
  }

  /// 根据安全清理执行的成功、已同步移除、部分失败、全失败或全跳过终态生成准确语义通知。
  func appendCleanupOutcomeNotification(for summary: SmartCareExecutionSummary) {
    if summary.succeededCount == 0 && summary.failedCount == 0 && summary.alreadyGoneCount > 0 {
      appendNotification(
        SmartCareNotification(
          title: L10n.tr("sync.notification.alreadyGone.title"),
          detail: L10n.tr("sync.alreadyGone.only", Int64(summary.alreadyGoneCount)),
          category: .info,
          targetSection: "smart_care"
        )
      )
      return
    }
    if summary.succeededCount == 0 && summary.failedCount > 0 {
      appendNotification(
        SmartCareNotification(
          title: L10n.tr("notifications.cleanFailed.title"),
          detail: L10n.tr("notifications.cleanFailed.detail", summary.failedCount),
          category: .healthAlert,
          targetSection: "deep_cleanup"
        )
      )
      return
    }
    if summary.succeededCount == 0 && summary.skippedUnsafeCount > 0 {
      appendNotification(
        SmartCareNotification(
          title: L10n.tr("notifications.cleanSkipped.title"),
          detail: L10n.tr("notifications.cleanSkipped.detail", summary.skippedUnsafeCount),
          category: .healthAlert,
          targetSection: "deep_cleanup"
        )
      )
      return
    }
    if summary.succeededCount > 0 && summary.failedCount > 0 {
      appendNotification(
        SmartCareNotification(
          title: L10n.tr("notifications.cleanPartial.title"),
          detail: L10n.tr(
            "notifications.cleanPartial.detail",
            summary.succeededCount,
            SmartCareFormatting.formatBytes(summary.freedBytes),
            summary.failedCount
          ),
          category: .healthAlert,
          targetSection: "my_activity"
        )
      )
      return
    }
    if summary.succeededCount > 0 {
      appendNotification(
        SmartCareNotification(
          title: L10n.tr("notifications.cleanDone.title"),
          detail: L10n.tr(
            "notifications.cleanDone.detail",
            summary.succeededCount,
            SmartCareFormatting.formatBytes(summary.freedBytes)
          ),
          category: .cleanupCompleted,
          targetSection: "my_activity"
        )
      )
    }
  }

  /// 从已有扫描报告派生初始通知条目列表。
  static func buildInitialNotifications(
    from report: SmartCareReport?
  ) -> [SmartCareNotification] {
    guard let report else { return [] }
    var items: [SmartCareNotification] = [
      SmartCareNotification(
        id: "init:scan:\(report.scannedAtEpochSecs)",
        title: L10n.tr("notifications.scanDone.title"),
        detail: L10n.tr(
          "notifications.scanDone.detail",
          Int(report.healthScore.score),
          Int(report.totalIssueCount),
          SmartCareFormatting.formatBytes(report.totalReclaimableBytes)
        ),
        category: report.healthScore.grade == .needsAttention ? .healthAlert : .scanCompleted,
        createdAt: report.scannedAtEpochSecs > 0
          ? Date(timeIntervalSince1970: TimeInterval(report.scannedAtEpochSecs))
          : Date(),
        isRead: false,
        targetSection: "smart_care"
      )
    ]
    if let updateCard = report.cards.first(where: { $0.dimension == .update }),
      updateCard.issueCount > 0
    {
      items.append(
        SmartCareNotification(
          id: "init:updates:\(report.scannedAtEpochSecs)",
          title: L10n.tr("notifications.updatesFound.title", Int(updateCard.issueCount)),
          detail: L10n.tr("notifications.updatesFound.detail"),
          category: .updatesFound,
          createdAt: Date(timeIntervalSince1970: TimeInterval(max(report.scannedAtEpochSecs, 1))),
          isRead: false,
          targetSection: "software"
        )
      )
    }
    return items
  }
}
