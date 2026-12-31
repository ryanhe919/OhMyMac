// 提供云盘直连、本地云盘与邮箱智能清理的 AI 复核结论统计、安全勾选护栏及触发辅助扩展。

import Foundation
import OhMyMacCore

extension CloudEmailAIReviewSupport {
  /// 统计指定条目 ID 列表在云盘与邮箱业务域下的五档 AI 审核结论数量。
  @MainActor
  public static func batchCounts(
    for itemIDs: [String],
    coordinator: AIReviewCoordinator
  ) -> CloudEmailAIReviewCounts {
    var safe = 0
    var caution = 0
    var keep = 0
    var suspicious = 0
    var uncertain = 0
    for itemID in itemIDs {
      guard let verdict = coordinator.verdict(for: itemID, in: .cloudAndEmail) else { continue }
      switch verdict.verdict {
      case .safeToProceed: safe += 1
      case .reviewCarefully: caution += 1
      case .recommendKeep: keep += 1
      case .suspicious: suspicious += 1
      case .uncertain: uncertain += 1
      }
    }
    return CloudEmailAIReviewCounts(
      safe: safe,
      caution: caution,
      keep: keep,
      suspicious: suspicious,
      uncertain: uncertain
    )
  }

  /// 严格筛选云端直连当前标签页中允许按 AI 安全建议勾选的文件 ID（绝不选中首位主副本与回收站文件）。
  @MainActor
  public static func safeSelectableRemoteFileIDs(
    tab: RemoteCloudFindingsTab,
    largeFiles: [RemoteCloudFile],
    staleFiles: [RemoteCloudFile],
    duplicateGroups: [RemoteCloudDuplicateGroup],
    coordinator: AIReviewCoordinator
  ) -> Set<String> {
    switch tab {
    case .cloudTrash:
      return []
    case .largeFiles:
      return safeFlatRemoteFileIDs(from: largeFiles, coordinator: coordinator)
    case .staleFiles:
      return safeFlatRemoteFileIDs(from: staleFiles, coordinator: coordinator)
    case .duplicates:
      var primaryIDs: Set<String> = []
      var safeFileIDs: Set<String> = []
      for group in duplicateGroups {
        if let primary = group.primaryFile {
          primaryIDs.insert(primary.id)
        }
        let redundant = group.redundantFiles.filter { !$0.isTrashed }
        let memberKeys = redundant.map {
          remoteDuplicateMemberItemID(groupID: group.id, file: $0)
        }
        let safeKeys = coordinator.safeItemIDs(among: memberKeys, in: .cloudAndEmail)
        for file in redundant {
          let memberKey = remoteDuplicateMemberItemID(groupID: group.id, file: file)
          if safeKeys.contains(memberKey) {
            safeFileIDs.insert(file.id)
          }
        }
      }
      safeFileIDs.subtract(primaryIDs)
      return safeFileIDs
    }
  }

  /// 按 AI 安全建议更新第三方云盘勾选集合，绝不选中主副本、回收站项且绝不自动执行清理。
  @MainActor
  public static func applyAISafeRemoteSelection(
    to store: RemoteCloudStore,
    coordinator: AIReviewCoordinator
  ) {
    guard !store.isMutationLocked, store.selectedTab != .cloudTrash else { return }
    let safeIDs = safeSelectableRemoteFileIDs(
      tab: store.selectedTab,
      largeFiles: store.filteredLargeFiles,
      staleFiles: store.filteredStaleFiles,
      duplicateGroups: store.filteredDuplicateGroups,
      coordinator: coordinator
    )
    store.clearSelection()
    for file in store.visibleSelectableFiles where safeIDs.contains(file.id) && !file.isTrashed {
      store.toggleSelection(for: file)
    }
  }

  /// 严格筛选邮箱清理中符合 AI 安全建议与 0.75 置信度阈值的邮件勾选键，避免低置信度与未审阅邮件级联误选。
  @MainActor
  public static func safeSelectableMailMessageKeys(
    from rows: [MailSenderGroupRowModel],
    coordinator: AIReviewCoordinator
  ) -> Set<String> {
    let minConfidence = AIReviewCoordinator.minimumSafeAutoSelectionConfidence
    var safeKeys: Set<String> = []
    for row in rows {
      let senderVerdict = coordinator.verdict(
        for: mailSenderGroupItemID(for: row),
        in: .cloudAndEmail
      )
      if let kind = senderVerdict?.verdict, kind == .recommendKeep || kind == .suspicious {
        continue
      }
      let senderSafeQualified =
        senderVerdict.map {
          $0.verdict.isSafeForAutoSelection && $0.confidence >= minConfidence
        } == true && row.visibleMessages.count <= CloudEmailAIReviewSupport.maxSampleSubjects
      for message in row.visibleMessages {
        let msgSelectionKey = MailCleanupStore.messageSelectionKey(
          accountID: row.accountID,
          messageID: message.id
        )
        let msgVerdict = coordinator.verdict(
          for: mailMessageItemID(accountID: row.accountID, messageID: message.id),
          in: .cloudAndEmail
        )
        if let msgVerdict {
          if msgVerdict.verdict.isSafeForAutoSelection && msgVerdict.confidence >= minConfidence {
            safeKeys.insert(msgSelectionKey)
          }
        } else if senderSafeQualified {
          safeKeys.insert(msgSelectionKey)
        }
      }
    }
    return safeKeys
  }

  /// 按 AI 安全建议更新邮箱清理选区，绝不勾选建议保留或可疑发件人且绝不自动归档或退订。
  @MainActor
  public static func applyAISafeMailSelection(
    to store: MailCleanupStore,
    coordinator: AIReviewCoordinator
  ) {
    guard !store.isMutationLocked else { return }
    let safeKeys = safeSelectableMailMessageKeys(
      from: store.filteredSenderGroups,
      coordinator: coordinator
    )
    store.clearSelection()
    for scoped in store.visibleScopedMessages where safeKeys.contains(scoped.id) {
      store.toggleMessageSelection(accountID: scoped.accountID, messageID: scoped.message.id)
    }
  }

  /// 严格筛选本地云盘文件中允许按 AI 建议勾选的可安全驱逐 iCloud 条目 ID 集合（绝不选中非 iCloud 项）。
  @MainActor
  public static func safeSelectableLocalCloudItemIDs(
    from items: [CloudStorageItem],
    safetyChecksByPath: [String: CloudEvictionSafetyCheck],
    coordinator: AIReviewCoordinator
  ) -> Set<String> {
    let eligible = items.filter { item in
      guard item.canSafelyEvict else { return false }
      return safetyChecksByPath[item.path]?.canEvict != false
    }
    let itemIDs = eligible.map(localCloudItemID(for:))
    let safeKeys = coordinator.safeItemIDs(among: itemIDs, in: .cloudAndEmail)
    return Set(
      eligible
        .filter { safeKeys.contains(localCloudItemID(for: $0)) }
        .map(\.id)
    )
  }

  /// 按 AI 安全建议更新本地云盘文件勾选集合，严格排除纯云端占位项及未上传受保护文件。
  @MainActor
  public static func applyAISafeLocalCloudSelection(
    to store: CloudCleanupStore,
    coordinator: AIReviewCoordinator
  ) {
    guard !store.isMutationLocked else { return }
    let safeIDs = safeSelectableLocalCloudItemIDs(
      from: store.filteredItems,
      safetyChecksByPath: store.safetyChecksByPath,
      coordinator: coordinator
    )
    store.clearSelection()
    for item in store.filteredItems where safeIDs.contains(item.id) {
      store.toggleSelection(for: item)
    }
  }

  /// 触发云盘与邮箱业务域的 AI 复核；若当前提供商尚未配置则拉起快捷配置弹窗。
  @MainActor
  public static func triggerReview(
    coordinator: AIReviewCoordinator,
    configActions: AIConfigActions?,
    items: [AIReviewItemInput],
    contextHint: String? = nil
  ) {
    guard !items.isEmpty else { return }
    if !coordinator.isActiveProviderConfigured {
      if let configActions {
        configActions.openQuickSetup()
      } else {
        Task {
          _ = await coordinator.review(
            domain: .cloudAndEmail,
            items: items,
            contextHint: contextHint
          )
        }
      }
      return
    }
    Task {
      _ = await coordinator.review(
        domain: .cloudAndEmail,
        items: items,
        contextHint: contextHint
      )
    }
  }

  /// 筛选扁平云端文件列表中未在回收站且经 AI 判定为可安全处理的条目 ID 集合。
  @MainActor
  private static func safeFlatRemoteFileIDs(
    from files: [RemoteCloudFile],
    coordinator: AIReviewCoordinator
  ) -> Set<String> {
    let eligible = files.filter { !$0.isTrashed }
    let keys = eligible.map(remoteFileItemID(for:))
    let safeKeys = coordinator.safeItemIDs(among: keys, in: .cloudAndEmail)
    return Set(
      eligible
        .filter { safeKeys.contains(remoteFileItemID(for: $0)) }
        .map(\.id)
    )
  }
}
