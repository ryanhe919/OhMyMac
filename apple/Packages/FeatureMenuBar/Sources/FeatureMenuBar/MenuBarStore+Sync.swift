// 为菜单栏状态容器提供跨模块事件总线订阅、外置卷预检剪枝与废纸篓残留弹窗实时同步能力。

import Darwin
import Foundation
import Observation
import OhMyMacCore

extension MenuBarStore {
  /// 清除清倒废纸篓后的即时 0 B 展示覆盖，防止新移入废纸篓的文件被误显示为空。
  func clearPostEmptyTrashOverride() {
    postEmptyTrashClearedAt = nil
  }

  /// 订阅全局跨模块状态变更总线以同步废纸篓覆盖、保护摘要与浏览器管家脏刷新标记。
  func subscribeToWorkspaceMutations() {
    mutationBus.subscribe(owner: self) { [weak self] event in
      guard let self else { return }
      switch event {
      case .filesRemoved(_, _, _, let movedToTrash):
        if movedToTrash {
          self.clearPostEmptyTrashOverride()
        }
      case .trashEmptied(let source, _):
        guard source != .menuBar else { return }
        self.markTrashEmptiedNow()
        Task { @MainActor [weak self] in
          guard let self else { return }
          _ = await self.metricsCoordinator.refreshIfStale(within: .seconds(1))
        }
      case .tccPermissionsChanged, .privacyCleaned, .malwareStateChanged, .softwareChanged:
        self.protectionSummaryNeedsRefresh = true
        if self.isPopoverOpen {
          self.protectionSummaryNeedsRefresh = false
          self.startProtectionRefresh()
        }
      case .browserCareChanged(let source):
        guard source != .menuBar else { return }
        self.browserCareNeedsRefresh = true
        if self.isPopoverOpen {
          self.browserCareNeedsRefresh = false
          self.startBrowserCareRefresh()
        }
      default:
        break
      }
    }
  }

  /// 监听指标协调器最新快照变化并在已挂载外置卷消失时及时剪枝隐藏文件预检缓存。
  func observeMetricsSnapshotForVolumePruning() {
    withObservationTracking {
      _ = metricsCoordinator.latestSnapshot
    } onChange: { [weak self] in
      Task { @MainActor [weak self] in
        guard let self else { return }
        self.pruneStaleExternalVolumePreviews()
        self.observeMetricsSnapshotForVolumePruning()
      }
    }
  }

  /// 监听守护协调器废纸篓应用残留提议列表变化，确保已打开的清理确认弹窗与实时提议保持一致。
  func observeDaemonOffersForSheetSync() {
    guard let daemonCoordinator else { return }
    withObservationTracking {
      _ = daemonCoordinator.trashLeftoverOffers
    } onChange: { [weak self] in
      Task { @MainActor [weak self] in
        guard let self else { return }
        self.syncPendingLeftoverOfferWithDaemon()
        self.observeDaemonOffersForSheetSync()
      }
    }
  }

  /// 根据最新指标快照中消失的外置卷挂载点从预检缓存中移除失效卷条目。
  public func pruneStaleExternalVolumePreviews() {
    guard snapshot != nil else { return }
    let currentMounted = WorkspacePathMatcher.normalizeSet(externalDisks.compactMap(\.mountPath))
    let disappeared = lastKnownMountedVolumePaths.subtracting(currentMounted)
    lastKnownMountedVolumePaths = currentMounted
    guard !disappeared.isEmpty else { return }
    externalVolumePreviews = externalVolumePreviews.filter { key, _ in
      let normalized = WorkspacePathMatcher.normalize(key)
      return normalized.isEmpty || !disappeared.contains(normalized)
    }
  }

  /// 将当前打开的废纸篓应用卸载残留确认弹窗与后台守护实时提议列表对齐，提议移除时自动关闭弹窗。
  public func syncPendingLeftoverOfferWithDaemon() {
    guard let pending = pendingLeftoverOfferForSheet, let daemonCoordinator else { return }
    if let live = daemonCoordinator.trashLeftoverOffers.first(where: { $0.id == pending.id }) {
      if live != pending {
        pendingLeftoverOfferForSheet = live
      }
      return
    }
    if daemonCoordinator.cleaningOfferID != pending.id {
      pendingLeftoverOfferForSheet = nil
      leftoverSheetError = nil
    }
  }

  /// 发现当前用户启动盘与全部外置挂载卷下真实存在的非符号链接废纸篓目录。
  public nonisolated static func discoverDefaultTrashTargets(
    from snapshot: SystemMetricsSnapshot?
  ) -> [MenuBarTrashTarget] {
    var targets: [MenuBarTrashTarget] = []
    let startupPath = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent(".Trash").path
    var startupStat = stat()
    if Darwin.lstat(startupPath, &startupStat) == 0,
      (startupStat.st_mode & S_IFMT) == S_IFDIR
    {
      targets.append(
        MenuBarTrashTarget(
          volumeLabel: snapshot?.disk.volumeName ?? "Macintosh HD",
          path: startupPath
        )
      )
    }
    let uid = Darwin.geteuid()
    for device in snapshot?.externalDevices ?? []
    where device.kind == ExternalDeviceMetric.externalDiskKind {
      guard let mountPath = device.mountPath else { continue }
      let volumeTrash = URL(fileURLWithPath: mountPath)
        .appendingPathComponent(".Trashes")
        .appendingPathComponent(String(uid)).path
      var statBuf = stat()
      if Darwin.lstat(volumeTrash, &statBuf) == 0,
        (statBuf.st_mode & S_IFMT) == S_IFDIR
      {
        targets.append(MenuBarTrashTarget(volumeLabel: device.name, path: volumeTrash))
      }
    }
    return targets
  }
}
