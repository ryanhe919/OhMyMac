// 验证菜单栏偏好持久化、SMAppService 开机自启状态转换与外置存储卷隐藏文件清理/弹出的安全隔离门禁。

import Foundation
import Testing

@testable import OhMyMacCore

/// 用于单元测试替代真实 SMAppService.mainApp 的可控开机自启测试桩。
private final class StubLaunchAtLoginController: LaunchAtLoginControlling, @unchecked Sendable {
  /// 模拟系统注册或注销失败的测试错误。
  struct StubError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
  }

  private let lock = NSLock()
  private var status: LaunchAtLoginStatus
  private var registerError: String?
  private var unregisterError: String?
  private var statusAfterRegister: LaunchAtLoginStatus
  private var statusAfterUnregister: LaunchAtLoginStatus
  private var openSettingsCount = 0

  /// 使用初始状态与操作后目标状态初始化开机自启测试桩。
  init(
    initialStatus: LaunchAtLoginStatus = .disabled,
    statusAfterRegister: LaunchAtLoginStatus = .enabled,
    statusAfterUnregister: LaunchAtLoginStatus = .disabled
  ) {
    self.status = initialStatus
    self.statusAfterRegister = statusAfterRegister
    self.statusAfterUnregister = statusAfterUnregister
  }

  /// 配置注册操作的目标状态与可选抛出错误。
  func configureRegister(nextStatus: LaunchAtLoginStatus, error: String? = nil) {
    lock.withLock {
      statusAfterRegister = nextStatus
      registerError = error
    }
  }

  /// 配置注销操作的目标状态与可选抛出错误。
  func configureUnregister(nextStatus: LaunchAtLoginStatus, error: String? = nil) {
    lock.withLock {
      statusAfterUnregister = nextStatus
      unregisterError = error
    }
  }

  /// 返回记录的打开系统登录项设置次数。
  var recordedOpenSettingsCount: Int {
    lock.withLock { openSettingsCount }
  }

  /// 返回当前模拟的系统登录项状态。
  func currentStatus() -> LaunchAtLoginStatus {
    lock.withLock { status }
  }

  /// 模拟向系统注册开机自启并在配置失败时抛出错误。
  func register() throws {
    try lock.withLock {
      if let err = registerError {
        throw StubError(message: err)
      }
      status = statusAfterRegister
    }
  }

  /// 模拟从系统注销开机自启并在配置失败时抛出错误。
  func unregister() throws {
    try lock.withLock {
      if let err = unregisterError {
        throw StubError(message: err)
      }
      status = statusAfterUnregister
    }
  }

  /// 记录调用打开系统登录项设置面板的次数而不拉起真实系统应用。
  @MainActor
  func openLoginItemsSettings() {
    lock.withLock {
      openSettingsCount += 1
    }
  }
}

/// 用于安全对抗与功能验证的可控外置存储卷硬件属性与弹出测试桩。
private final class StubExternalVolumeController: ExternalVolumeControlling, @unchecked Sendable {
  /// 模拟卷被占用无法弹出时的错误类型。
  struct BusyError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
  }

  private let lock = NSLock()
  private var infoByPath: [String: VolumeInspectionInfo] = [:]
  private var ejectErrorByPath: [String: String] = [:]
  private var ejectedPaths: [String] = []

  /// 为指定卷路径配置模拟的硬件挂载属性。
  func setInfo(_ info: VolumeInspectionInfo, for path: String) {
    let canonical = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    lock.withLock {
      infoByPath[canonical] = info
    }
  }

  /// 为指定卷路径配置弹出失败错误文案以模拟文件占用状态。
  func setEjectError(_ message: String?, for path: String) {
    let canonical = URL(fileURLWithPath: path).resolvingSymlinksInPath().path
    lock.withLock {
      ejectErrorByPath[canonical] = message
    }
  }

  /// 返回累计成功触发安全弹出的卷路径记录。
  var recordedEjectedPaths: [String] {
    lock.withLock { ejectedPaths }
  }

  /// 查询指定挂载卷的模拟硬件属性，未配置时默认返回内部只读卷以保持保守安全语义。
  func inspectVolume(at url: URL) throws -> VolumeInspectionInfo {
    let canonical = url.resolvingSymlinksInPath().path
    return lock.withLock {
      infoByPath[canonical]
        ?? VolumeInspectionInfo(
          isInternal: true,
          isReadOnly: true,
          isLocal: true,
          isEjectable: false,
          isRemovable: false
        )
    }
  }

  /// 模拟卸载并弹出目标卷，若配置了占用错误则抛出。
  func unmountAndEject(at url: URL) async throws {
    let canonical = url.resolvingSymlinksInPath().path
    try lock.withLock {
      if let err = ejectErrorByPath[canonical] {
        throw BusyError(message: err)
      }
      ejectedPaths.append(canonical)
    }
  }
}

/// 覆盖菜单栏偏好持久化、SMAppService 状态迁移及外置卷安全清理与弹出的核心单元测试套件。
@Suite("MenuBarServicesUnitTests")
struct MenuBarServicesUnitTests {
  /// 验证菜单栏伴侣与后台保活偏好在隔离 UserDefaults 中的默认值、持久化与重新加载行为。
  @Test("MenuBarPreferences persists companion and keep-running flags in isolated UserDefaults")
  @MainActor
  func preferencesPersistInIsolatedDefaults() throws {
    let suiteName = "dev.ohmymac.tests.menubar.prefs.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let controller = StubLaunchAtLoginController(initialStatus: .disabled)
    let prefs = MenuBarPreferences(userDefaults: defaults, launchAtLoginController: controller)
    #expect(prefs.isMenuBarCompanionEnabled)
    #expect(prefs.keepRunningWhenMainWindowClosed)
    #expect(prefs.shouldKeepRunningInBackground)

    prefs.keepRunningWhenMainWindowClosed = false
    #expect(!prefs.shouldKeepRunningInBackground)

    prefs.keepRunningWhenMainWindowClosed = true
    prefs.isMenuBarCompanionEnabled = false
    #expect(!prefs.shouldKeepRunningInBackground)

    let reloaded = MenuBarPreferences(userDefaults: defaults, launchAtLoginController: controller)
    #expect(!reloaded.isMenuBarCompanionEnabled)
    #expect(reloaded.keepRunningWhenMainWindowClosed)
    #expect(!reloaded.shouldKeepRunningInBackground)

    var recordedCallbackValues: [Bool] = []
    reloaded.onCompanionEnabledChanged = { enabled in
      recordedCallbackValues.append(enabled)
    }
    reloaded.isMenuBarCompanionEnabled = true
    reloaded.isMenuBarCompanionEnabled = false
    #expect(recordedCallbackValues == [true, false])

    reloaded.postNavigationRequest(target: .deepCleanup)
    #expect(reloaded.consumePendingNavigationTarget() == .deepCleanup)
    #expect(reloaded.consumePendingNavigationTarget() == nil)

    reloaded.markPendingScreenCleaningSheet()
    #expect(reloaded.consumePendingScreenCleaningSheet())
    #expect(!reloaded.consumePendingScreenCleaningSheet())
  }

  /// 验证 SMAppService 状态转换（启用、禁用、需审批与异常回滚）均准确同步至偏好存储。
  @Test("MenuBarPreferences handles launch-at-login transitions, requiresApproval, and rollback")
  @MainActor
  func launchAtLoginTransitionsAndRollback() throws {
    let suiteName = "dev.ohmymac.tests.menubar.login.\(UUID().uuidString)"
    let defaults = try #require(UserDefaults(suiteName: suiteName))
    defer { defaults.removePersistentDomain(forName: suiteName) }

    let controller = StubLaunchAtLoginController(initialStatus: .disabled)
    let prefs = MenuBarPreferences(userDefaults: defaults, launchAtLoginController: controller)
    #expect(prefs.launchAtLoginStatus == .disabled)
    #expect(!prefs.isLaunchAtLoginEnabled)

    controller.configureRegister(nextStatus: .enabled)
    #expect(prefs.setLaunchAtLoginEnabled(true))
    #expect(prefs.launchAtLoginStatus == .enabled)
    #expect(prefs.isLaunchAtLoginEnabled)
    #expect(prefs.lastLaunchAtLoginError == nil)

    controller.configureUnregister(nextStatus: .disabled)
    #expect(prefs.setLaunchAtLoginEnabled(false))
    #expect(prefs.launchAtLoginStatus == .disabled)
    #expect(!prefs.isLaunchAtLoginEnabled)

    controller.configureRegister(nextStatus: .requiresApproval)
    #expect(prefs.setLaunchAtLoginEnabled(true))
    #expect(prefs.launchAtLoginStatus == .requiresApproval)
    #expect(!prefs.isLaunchAtLoginEnabled)
    prefs.openLoginItemsSettings()
    #expect(controller.recordedOpenSettingsCount == 1)

    controller.configureRegister(nextStatus: .enabled, error: "BTM rejected registration")
    #expect(!prefs.setLaunchAtLoginEnabled(true))
    #expect(prefs.launchAtLoginStatus == .requiresApproval)
    #expect(prefs.lastLaunchAtLoginError?.contains("BTM rejected") == true)

    controller.configureRegister(nextStatus: .enabled, error: nil)
    try controller.register()
    prefs.refreshLaunchAtLoginStatus()
    #expect(prefs.launchAtLoginStatus == .enabled)
    #expect(prefs.lastLaunchAtLoginError == nil)
  }

  /// 验证外置卷安全护栏无条件拒绝根目录、系统目录、主目录、路径穿越、符号链接卷根及只读或内置卷。
  @Test(
    "ExternalVolumeUtilityService strictly blocks unsafe paths, symlinks, and read-only volumes")
  func externalVolumeSecurityRejectsUnsafeTargets() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-ext-sec-\(UUID().uuidString)", isDirectory: true)
    let syntheticVolumes = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let outsideDir = tempRoot.appendingPathComponent("OutsideSecret", isDirectory: true)
    let readOnlyVol = syntheticVolumes.appendingPathComponent("ReadOnlySSD", isDirectory: true)
    let internalVol = syntheticVolumes.appendingPathComponent("InternalData", isDirectory: true)
    let symlinkVol = syntheticVolumes.appendingPathComponent("EvilLinkVol", isDirectory: false)
    try FileManager.default.createDirectory(at: readOnlyVol, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: internalVol, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: outsideDir, withIntermediateDirectories: true)
    try FileManager.default.createSymbolicLink(at: symlinkVol, withDestinationURL: outsideDir)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let controller = StubExternalVolumeController()
    controller.setInfo(
      VolumeInspectionInfo(
        isInternal: false, isReadOnly: true, isLocal: true, isEjectable: true, isRemovable: true),
      for: readOnlyVol.path
    )
    controller.setInfo(
      VolumeInspectionInfo(
        isInternal: true, isReadOnly: false, isLocal: true, isEjectable: false, isRemovable: false),
      for: internalVol.path
    )

    let service = ExternalVolumeUtilityService(
      engine: MockOhMyMacEngine(simulatedDelayMs: 0),
      volumeController: controller,
      allowedVolumesRoot: syntheticVolumes.path,
      trashItemHandler: { url in
        try FileManager.default.removeItem(at: url)
        return nil
      }
    )

    let homeDocs = FileManager.default.homeDirectoryForCurrentUser
      .appendingPathComponent("Documents").path
    let unsafePaths = [
      "/",
      "/System",
      "/Applications",
      homeDocs,
      syntheticVolumes.path,
      "\(syntheticVolumes.path)/ReadOnlySSD/../OutsideSecret",
      "\(syntheticVolumes.path)/ReadOnlySSD/SubFolder",
      "relative/path",
    ]
    for path in unsafePaths {
      await #expect(throws: ExternalVolumeUtilityError.self) {
        _ = try await service.cleanHiddenServiceFiles(at: path)
      }
    }

    await #expect(throws: ExternalVolumeUtilityError.symlinkRejected(symlinkVol.path)) {
      _ = try await service.cleanHiddenServiceFiles(at: symlinkVol.path)
    }

    await #expect(
      throws: ExternalVolumeUtilityError.volumeNotExternalOrWritable(readOnlyVol.path)
    ) {
      _ = try await service.cleanHiddenServiceFiles(at: readOnlyVol.path)
    }

    await #expect(
      throws: ExternalVolumeUtilityError.volumeNotExternalOrWritable(internalVol.path)
    ) {
      _ = try await service.cleanHiddenServiceFiles(at: internalVol.path)
    }
  }

  /// 验证仅清理合法外置卷内的常规 .DS_Store 与 ._* 文件，严格跳过符号链接诱饵、元数据目录与普通用户文件。
  @Test(
    "ExternalVolumeUtilityService cleans only regular .DS_Store and ._* while skipping symlinks")
  func externalVolumeCleansOnlyRegularHiddenServiceFiles() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-ext-clean-\(UUID().uuidString)", isDirectory: true)
    let syntheticVolumes = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let diskURL = syntheticVolumes.appendingPathComponent("StudioSSD", isDirectory: true)
    let subDir = diskURL.appendingPathComponent("Photos", isDirectory: true)
    let trashesDir = diskURL.appendingPathComponent(".TRASHES", isDirectory: true)
    let gitDir = diskURL.appendingPathComponent(".GIT", isDirectory: true)
    let outsideSecret = tempRoot.appendingPathComponent("do-not-delete.txt")
    let outsideSubDir = tempRoot.appendingPathComponent("OutsideDir", isDirectory: true)
    let outsideDSStore = outsideSubDir.appendingPathComponent(".DS_Store")
    try FileManager.default.createDirectory(at: subDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: trashesDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: gitDir, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: outsideSubDir, withIntermediateDirectories: true)
    try Data("secret".utf8).write(to: outsideSecret)
    try Data("outside-ds".utf8).write(to: outsideDSStore)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let rootDSStore = diskURL.appendingPathComponent(".DS_Store")
    let nestedAppleDouble = subDir.appendingPathComponent("._vacation.jpg")
    let userNotes = diskURL.appendingPathComponent("notes.txt")
    let userPhoto = subDir.appendingPathComponent("vacation.jpg")
    let gitignore = diskURL.appendingPathComponent(".gitignore")
    let trashDSStore = trashesDir.appendingPathComponent(".DS_Store")
    let gitDSStore = gitDir.appendingPathComponent(".DS_Store")
    let symlinkDSStore = subDir.appendingPathComponent(".DS_Store")
    let symlinkSubDir = diskURL.appendingPathComponent("EscapeLinkDir")

    try Data(repeating: 0x41, count: 512).write(to: rootDSStore)
    try Data(repeating: 0x42, count: 256).write(to: nestedAppleDouble)
    try Data("important notes".utf8).write(to: userNotes)
    try Data("jpeg data".utf8).write(to: userPhoto)
    try Data("*.log".utf8).write(to: gitignore)
    try Data("in trash".utf8).write(to: trashDSStore)
    try Data("in git".utf8).write(to: gitDSStore)
    try FileManager.default.createSymbolicLink(
      at: symlinkDSStore, withDestinationURL: outsideSecret)
    try FileManager.default.createSymbolicLink(
      at: symlinkSubDir, withDestinationURL: outsideSubDir)

    let controller = StubExternalVolumeController()
    controller.setInfo(
      VolumeInspectionInfo(
        isInternal: false, isReadOnly: false, isLocal: true, isEjectable: false,
        isRemovable: false, isDiskImage: false),
      for: diskURL.path
    )

    let service = ExternalVolumeUtilityService(
      engine: MockOhMyMacEngine(simulatedDelayMs: 0),
      volumeController: controller,
      allowedVolumesRoot: syntheticVolumes.path,
      trashItemHandler: { url in
        try FileManager.default.removeItem(at: url)
        return nil
      }
    )

    let preview = try await service.previewHiddenServiceFiles(at: diskURL.path)
    #expect(preview.candidates.count == 2)
    #expect(preview.skippedSymlinks == 2)
    #expect(preview.totalBytes > 0)

    let result = try await service.cleanHiddenServiceFiles(at: diskURL.path)
    #expect(result.removedCount == 2)
    #expect(result.failedCount == 0)
    #expect(result.reclaimedBytes > 0)

    #expect(!FileManager.default.fileExists(atPath: rootDSStore.path))
    #expect(!FileManager.default.fileExists(atPath: nestedAppleDouble.path))
    #expect(FileManager.default.fileExists(atPath: userNotes.path))
    #expect(FileManager.default.fileExists(atPath: userPhoto.path))
    #expect(FileManager.default.fileExists(atPath: gitignore.path))
    #expect(FileManager.default.fileExists(atPath: trashDSStore.path))
    #expect(FileManager.default.fileExists(atPath: gitDSStore.path))
    #expect(FileManager.default.fileExists(atPath: outsideSecret.path))
    #expect(FileManager.default.fileExists(atPath: outsideDSStore.path))
    let symlinkAttr = try FileManager.default.attributesOfItem(atPath: symlinkDSStore.path)
    #expect(symlinkAttr[.type] as? FileAttributeType == .typeSymbolicLink)
  }

  /// 验证安全弹出操作在可推出卷上成功执行，并在卷被占用时向上层抛出明确错误。
  @Test("ExternalVolumeUtilityService handles safe eject success and surfaces busy-volume errors")
  func externalVolumeSafeEjectSuccessAndBusyFailure() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-ext-eject-\(UUID().uuidString)", isDirectory: true)
    let syntheticVolumes = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let diskURL = syntheticVolumes.appendingPathComponent("BackupUSB", isDirectory: true)
    try FileManager.default.createDirectory(at: diskURL, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let controller = StubExternalVolumeController()
    controller.setInfo(
      VolumeInspectionInfo(
        isInternal: false, isReadOnly: true, isLocal: true, isEjectable: true, isRemovable: true),
      for: diskURL.path
    )

    let service = ExternalVolumeUtilityService(
      engine: MockOhMyMacEngine(simulatedDelayMs: 0),
      volumeController: controller,
      allowedVolumesRoot: syntheticVolumes.path
    )

    try await service.safeEjectVolume(at: diskURL.path)
    #expect(controller.recordedEjectedPaths.count == 1)

    controller.setEjectError("Volume is currently in use by Finder", for: diskURL.path)
    do {
      try await service.safeEjectVolume(at: diskURL.path)
      Issue.record("Expected busy volume error to be thrown")
    } catch let error as ExternalVolumeUtilityError {
      if case .ejectFailed(_, let reason) = error {
        #expect(reason.contains("in use by Finder"))
      } else {
        Issue.record("Unexpected error case: \(error)")
      }
    }
  }

  /// 验证固定外置 SSD 支持清理与安全弹出、虚拟磁盘镜像被拒绝且预检严格响应结构化任务取消。
  @Test("ExternalVolumeUtilityService supports fixed external SSDs, rejects DMG, and cancels")
  func externalVolumeFixedSsdDiskImageRejectionAndCancellation() async throws {
    let tempRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-ext-ssd-\(UUID().uuidString)", isDirectory: true)
    let syntheticVolumes = tempRoot.appendingPathComponent("Volumes", isDirectory: true)
    let ssdURL = syntheticVolumes.appendingPathComponent("ThunderboltSSD", isDirectory: true)
    let dmgURL = syntheticVolumes.appendingPathComponent("AppInstallerDMG", isDirectory: true)
    try FileManager.default.createDirectory(at: ssdURL, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(at: dmgURL, withIntermediateDirectories: true)
    try Data(repeating: 0x11, count: 64).write(to: ssdURL.appendingPathComponent(".DS_Store"))
    defer { try? FileManager.default.removeItem(at: tempRoot) }

    let controller = StubExternalVolumeController()
    controller.setInfo(
      VolumeInspectionInfo(
        isInternal: false, isReadOnly: false, isLocal: true, isEjectable: false,
        isRemovable: false, isDiskImage: false),
      for: ssdURL.path
    )
    controller.setInfo(
      VolumeInspectionInfo(
        isInternal: false, isReadOnly: false, isLocal: true, isEjectable: true,
        isRemovable: true, isDiskImage: true),
      for: dmgURL.path
    )

    let service = ExternalVolumeUtilityService(
      engine: MockOhMyMacEngine(simulatedDelayMs: 0),
      volumeController: controller,
      allowedVolumesRoot: syntheticVolumes.path,
      trashItemHandler: { url in
        try FileManager.default.removeItem(at: url)
        return nil
      }
    )

    await #expect(
      throws: ExternalVolumeUtilityError.volumeNotExternalOrWritable(dmgURL.path)
    ) {
      _ = try await service.previewHiddenServiceFiles(at: dmgURL.path)
    }

    try await service.safeEjectVolume(at: ssdURL.path)
    #expect(controller.recordedEjectedPaths.count == 1)

    let (gateStream, gateContinuation) = AsyncStream.makeStream(of: Void.self)
    let cancelledTask = Task {
      for await _ in gateStream {
        break
      }
      return try await service.previewHiddenServiceFiles(at: ssdURL.path)
    }
    cancelledTask.cancel()
    gateContinuation.yield(())
    gateContinuation.finish()
    await #expect(throws: CancellationError.self) {
      _ = try await cancelledTask.value
    }
  }
}
