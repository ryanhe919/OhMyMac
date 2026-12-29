// 验证 ICloudEvictionService 全套安全驱逐护栏、符号链接根目录拦截与正向云盘废纸篓边界的对抗测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 记录驱逐与废纸篓调用并按路径返回可控 iCloud 同步状态的测试替身控制器。
private final class StubUbiquitousController: UbiquitousFileControlling, @unchecked Sendable {
  private let lock = NSLock()
  private var statuses: [String: UbiquitousItemStatus] = [:]
  private var evictedPaths: [String] = []
  private var trashedPaths: [String] = []

  /// 为指定绝对路径注册模拟 iCloud 同步状态响应。
  func setStatus(_ status: UbiquitousItemStatus, forPath path: String) {
    lock.withLock { statuses[path] = status }
  }

  /// 返回已放行调用驱逐与废纸篓的绝对路径快照。
  func recordedCalls() -> (evicted: [String], trashed: [String]) {
    lock.withLock { (evictedPaths, trashedPaths) }
  }

  /// 返回指定路径的模拟 iCloud 资源状态。
  func ubiquitousStatus(at url: URL) throws -> UbiquitousItemStatus {
    if let status = lock.withLock({ statuses[url.path] }) {
      return status
    }
    return UbiquitousItemStatus(
      isUbiquitousItem: nil,
      isUploaded: nil,
      isUploading: nil,
      isDownloading: nil,
      hasUnresolvedConflicts: nil,
      uploadingErrorDescription: nil,
      downloadState: .unknown
    )
  }

  /// 记录驱逐调用并验证不会在被阻断场景下触发。
  func evictUbiquitousItem(at url: URL) throws {
    lock.withLock { evictedPaths.append(url.path) }
  }

  /// 记录废纸篓调用并移除沙盒文件模拟移入废纸篓。
  func trashItem(at url: URL) throws -> URL {
    lock.withLock { trashedPaths.append(url.path) }
    try FileManager.default.removeItem(at: url)
    return URL(fileURLWithPath: "/Users/demo/.Trash/\(url.lastPathComponent)")
  }
}

/// 覆盖 iCloud Drive 安全驱逐不变量与废纸篓正向云盘边界的安全对抗测试套件。
@Suite("Security: iCloud Eviction & Cloud Delete Guards")
struct ICloudEvictionSecurityTests {
  /// 构造包含沙盒 iCloud Drive 与 CloudStorage 目录树的隔离测试夹具。
  private func makeSandbox() throws -> (
    root: URL, iCloudRoot: URL, cloudDocs: URL, cloudStorageRoot: URL
  ) {
    let rawRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-icloud-sec-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: rawRoot, withIntermediateDirectories: true)
    let root = rawRoot.resolvingSymlinksInPath()
    let iCloudRoot = root.appendingPathComponent("Library/Mobile Documents", isDirectory: true)
    let cloudDocs = iCloudRoot.appendingPathComponent("com~apple~CloudDocs", isDirectory: true)
    let cloudStorageRoot = root.appendingPathComponent("Library/CloudStorage", isDirectory: true)
    try FileManager.default.createDirectory(at: cloudDocs, withIntermediateDirectories: true)
    try FileManager.default.createDirectory(
      at: cloudStorageRoot.appendingPathComponent(
        "GoogleDrive-test@example.com", isDirectory: true),
      withIntermediateDirectories: true
    )
    return (root, iCloudRoot, cloudDocs, cloudStorageRoot)
  }

  /// 向指定沙盒文件写入非零字节以分配真实物理磁盘块。
  private func writeSolidFile(at url: URL, byteCount: Int = 16_384) throws {
    let dir = url.deletingLastPathComponent()
    try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
    try Data(repeating: 0x5A, count: byteCount).write(to: url, options: .atomic)
  }

  /// 构造通过全部安全不变量的已上传且非上传中常规 iCloud 文件状态。
  private func safeUploadedStatus() -> UbiquitousItemStatus {
    UbiquitousItemStatus(
      isUbiquitousItem: true,
      isUploaded: true,
      isUploading: false,
      isDownloading: false,
      hasUnresolvedConflicts: false,
      uploadingErrorDescription: nil,
      downloadState: .current
    )
  }

  /// 构造覆盖未上传、上传中、下载中、冲突、错误、非 iCloud 项与已驱逐态的对抗测试矩阵。
  private func unsafeUbiquitousTestCases()
    -> [(name: String, status: UbiquitousItemStatus, expected: CloudEvictBlockReason)]
  {
    [
      (
        "pending_upload.mov",
        UbiquitousItemStatus(
          isUbiquitousItem: true, isUploaded: false, isUploading: false, isDownloading: false,
          hasUnresolvedConflicts: false, uploadingErrorDescription: nil, downloadState: .current),
        .notUploaded
      ),
      (
        "nil_uploaded.mov",
        UbiquitousItemStatus(
          isUbiquitousItem: true, isUploaded: nil, isUploading: false, isDownloading: false,
          hasUnresolvedConflicts: false, uploadingErrorDescription: nil, downloadState: .current),
        .notUploaded
      ),
      (
        "uploading_mid_edit.mov",
        UbiquitousItemStatus(
          isUbiquitousItem: true, isUploaded: true, isUploading: true, isDownloading: false,
          hasUnresolvedConflicts: false, uploadingErrorDescription: nil, downloadState: .current),
        .currentlyUploading
      ),
      (
        "nil_uploading.mov",
        UbiquitousItemStatus(
          isUbiquitousItem: true, isUploaded: true, isUploading: nil, isDownloading: false,
          hasUnresolvedConflicts: false, uploadingErrorDescription: nil, downloadState: .current),
        .currentlyUploading
      ),
      (
        "downloading_now.mov",
        UbiquitousItemStatus(
          isUbiquitousItem: true, isUploaded: true, isUploading: false, isDownloading: true,
          hasUnresolvedConflicts: false, uploadingErrorDescription: nil, downloadState: .current),
        .currentlyDownloading
      ),
      (
        "conflict.pages",
        UbiquitousItemStatus(
          isUbiquitousItem: true, isUploaded: true, isUploading: false, isDownloading: false,
          hasUnresolvedConflicts: true, uploadingErrorDescription: nil, downloadState: .current),
        .unresolvedConflicts
      ),
      (
        "upload_error.zip",
        UbiquitousItemStatus(
          isUbiquitousItem: true, isUploaded: true, isUploading: false, isDownloading: false,
          hasUnresolvedConflicts: false, uploadingErrorDescription: "Quota exceeded",
          downloadState: .current),
        .uploadingError("Quota exceeded")
      ),
      (
        "not_ubiquitous.bin",
        UbiquitousItemStatus(
          isUbiquitousItem: false, isUploaded: true, isUploading: false, isDownloading: false,
          hasUnresolvedConflicts: false, uploadingErrorDescription: nil, downloadState: .current),
        .notUbiquitousItem
      ),
      (
        "already_evicted.pdf",
        UbiquitousItemStatus(
          isUbiquitousItem: true, isUploaded: true, isUploading: false, isDownloading: false,
          hasUnresolvedConflicts: false, uploadingErrorDescription: nil,
          downloadState: .notDownloaded),
        .alreadyEvicted
      ),
    ]
  }

  /// 验证未上传、正在上传本地编辑、正在下载、同步冲突与上传错误均被严格禁止驱逐。
  @Test("Refuses eviction for notUploaded, isUploading=true/nil, downloading, conflicts, or errors")
  func refusesEvictionOnAllUnsafeUbiquitousStates() async throws {
    let sandbox = try makeSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let controller = StubUbiquitousController()
    let service = ICloudEvictionService(
      engine: engine,
      controller: controller,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorageRoot
    )

    var emptyRejected = false
    do {
      _ = try await service.evictLocalCopies(paths: [])
    } catch OhMyMacEngineError.invalidArgument {
      emptyRejected = true
    }
    #expect(emptyRejected)

    let cases = unsafeUbiquitousTestCases()
    var paths: [String] = []
    for item in cases {
      let url = sandbox.cloudDocs.appendingPathComponent(item.name)
      try writeSolidFile(at: url)
      controller.setStatus(item.status, forPath: url.path)
      paths.append(url.path)
    }

    let report = try await service.evictLocalCopies(paths: paths)
    #expect(report.evictedCount == 0)
    #expect(report.blockedCount == UInt32(cases.count))
    #expect(report.failedCount == 0)
    #expect(controller.recordedCalls().evicted.isEmpty)

    for (index, item) in cases.enumerated() {
      #expect(report.outcomes[index].succeeded == false)
      #expect(report.outcomes[index].blockedReason == item.expected)
    }
  }

  /// 验证目录递归驱逐、空白修饰路径、容器外路径与任意层级符号链接均被安全驱逐护栏拒绝。
  @Test("Refuses eviction of directories (S_IFDIR), whitespace-padded paths, and symlinks")
  func refusesEvictionForDirectoriesPaddedPathsAndSymlinks() async throws {
    let sandbox = try makeSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let engine = MockOhMyMacEngine(scenario: .populated, simulatedDelayMs: 0)
    let controller = StubUbiquitousController()
    let service = ICloudEvictionService(
      engine: engine,
      controller: controller,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorageRoot
    )

    let folder = sandbox.cloudDocs.appendingPathComponent("Projects", isDirectory: true)
    let insideFile = folder.appendingPathComponent("Draft.bin")
    try writeSolidFile(at: insideFile)
    controller.setStatus(safeUploadedStatus(), forPath: folder.path)
    controller.setStatus(safeUploadedStatus(), forPath: insideFile.path)

    let outsideFile = sandbox.root.appendingPathComponent("Outside.bin")
    try writeSolidFile(at: outsideFile)
    controller.setStatus(safeUploadedStatus(), forPath: outsideFile.path)

    let leafSymlink = sandbox.cloudDocs.appendingPathComponent("LeafSymlink.bin")
    try FileManager.default.createSymbolicLink(
      atPath: leafSymlink.path,
      withDestinationPath: outsideFile.path
    )
    controller.setStatus(safeUploadedStatus(), forPath: leafSymlink.path)

    #expect(service.inspectEvictionSafety(path: folder.path).blockReason == .notRegularFile)
    #expect(
      service.inspectEvictionSafety(path: " \(insideFile.path) ").blockReason == .invalidPath)
    #expect(
      service.inspectEvictionSafety(path: outsideFile.path).blockReason == .outsideICloudDrive)
    #expect(
      service.inspectEvictionSafety(path: sandbox.cloudDocs.path).blockReason == .protectedPath)
    #expect(service.inspectEvictionSafety(path: leafSymlink.path).blockReason == .symlinkDetected)

    let report = try await service.evictLocalCopies(paths: [
      folder.path, " \(insideFile.path) ", outsideFile.path, leafSymlink.path,
    ])
    #expect(report.evictedCount == 0)
    #expect(report.blockedCount == 4)
    #expect(controller.recordedCalls().evicted.isEmpty)
  }

  /// 验证当 Mobile Documents 根目录自身为符号链接时绝不跟随并拒绝驱逐与废纸篓删除。
  @Test("Refuses eviction and trash when Mobile Documents root itself is a symlink")
  func refusesSymlinkedMobileDocumentsRoot() async throws {
    let rawRoot = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-icloud-rootlink-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: rawRoot, withIntermediateDirectories: true)
    let root = rawRoot.resolvingSymlinksInPath()
    defer { try? FileManager.default.removeItem(at: root) }

    let victimDir = root.appendingPathComponent("VictimData/com~apple~CloudDocs", isDirectory: true)
    let victimFile = victimDir.appendingPathComponent("Private.pdf")
    try writeSolidFile(at: victimFile)

    let libraryDir = root.appendingPathComponent("Library", isDirectory: true)
    try FileManager.default.createDirectory(at: libraryDir, withIntermediateDirectories: true)
    let symlinkedMobileDocs = libraryDir.appendingPathComponent("Mobile Documents")
    try FileManager.default.createSymbolicLink(
      atPath: symlinkedMobileDocs.path,
      withDestinationPath: root.appendingPathComponent("VictimData").path
    )
    let candidatePath =
      symlinkedMobileDocs
      .appendingPathComponent("com~apple~CloudDocs/Private.pdf").path

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let controller = StubUbiquitousController()
    controller.setStatus(safeUploadedStatus(), forPath: candidatePath)
    let service = ICloudEvictionService(
      engine: engine,
      controller: controller,
      iCloudRootURL: symlinkedMobileDocs,
      cloudStorageRootURL: libraryDir.appendingPathComponent("CloudStorage", isDirectory: true)
    )

    #expect(service.inspectEvictionSafety(path: candidatePath).blockReason == .outsideICloudDrive)
    let trashReport = try await service.trashCloudItems(
      paths: [candidatePath],
      confirmedCloudDelete: true
    )
    #expect(trashReport.trashedCount == 0)
    #expect(trashReport.failedCount == 1)
    #expect(controller.recordedCalls().trashed.isEmpty)
    #expect(FileManager.default.fileExists(atPath: victimFile.path))
  }

  /// 验证废纸篓删除强制正向云盘归属、拦截任意外部文档与大小写变体挂载根擦除，且占位符计 0 字节。
  @Test("Enforces positive cloud containment, blocks case-variant root wipes, and reports 0B stubs")
  func trashCloudItemsEnforcesPositiveContainmentAndCaseInsensitiveRootProtection() async throws {
    let sandbox = try makeSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let controller = StubUbiquitousController()
    let service = ICloudEvictionService(
      engine: engine,
      controller: controller,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorageRoot
    )

    let outsideDoc = sandbox.root.appendingPathComponent("Documents/Secret.pdf")
    try writeSolidFile(at: outsideDoc)
    let validICloudFile = sandbox.cloudDocs.appendingPathComponent("OldBackup.zip")
    try writeSolidFile(at: validICloudFile, byteCount: 16_384)
    let stubFile = sandbox.cloudDocs.appendingPathComponent(".CloudOnly.mov.icloud")
    try writeSolidFile(at: stubFile, byteCount: 4_096)

    var unconfirmedRejected = false
    do {
      _ = try await service.trashCloudItems(
        paths: [validICloudFile.path],
        confirmedCloudDelete: false
      )
    } catch OhMyMacEngineError.invalidArgument {
      unconfirmedRejected = true
    }
    #expect(unconfirmedRejected)

    let lowerMountRoot = sandbox.cloudStorageRoot
      .appendingPathComponent("GoogleDrive-test@example.com").path.lowercased()
    let lowerCloudDocsRoot = sandbox.cloudDocs.path.lowercased()

    let report = try await service.trashCloudItems(
      paths: [
        outsideDoc.path,
        lowerMountRoot,
        lowerCloudDocsRoot,
        stubFile.path,
        validICloudFile.path,
      ],
      confirmedCloudDelete: true
    )
    #expect(report.trashedCount == 2)
    #expect(report.failedCount == 3)
    #expect(FileManager.default.fileExists(atPath: outsideDoc.path))
    #expect(controller.recordedCalls().trashed == [stubFile.path, validICloudFile.path])
    #expect(report.outcomes[3].bytesReclaimed == 0)
    #expect(report.outcomes[4].bytesReclaimed >= 16_384)
  }

  /// 验证仅当全部安全不变量满足时才放行常规 iCloud 文件本地驱逐并准确记录活动历史。
  @Test("Allows eviction only when all invariants hold and records cloud activity")
  func allowsEvictionWhenFullyUploadedAndRecordsActivity() async throws {
    let sandbox = try makeSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let controller = StubUbiquitousController()
    let service = ICloudEvictionService(
      engine: engine,
      controller: controller,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorageRoot
    )

    let safeFile = sandbox.cloudDocs.appendingPathComponent("Videos/Launch.mov")
    try writeSolidFile(at: safeFile, byteCount: 32_768)
    controller.setStatus(safeUploadedStatus(), forPath: safeFile.path)

    let report = try await service.evictLocalCopies(paths: [safeFile.path])
    #expect(report.evictedCount == 1)
    #expect(report.blockedCount == 0)
    #expect(report.failedCount == 0)
    #expect(report.totalReclaimedBytes >= 32_768)
    #expect(controller.recordedCalls().evicted == [safeFile.path])

    let activities = try engine.listActivities(limit: 10, module: .cloud)
    #expect(activities.count == 1)
    #expect(activities[0].action == "evict_icloud_local")
    #expect(activities[0].status == .succeeded)
  }

  /// 验证当全部候选 iCloud 文件均已不存在（alreadyGone）时不写入 0 项成功的虚假活动审计记录。
  @Test("Does not record a 0-item succeeded activity when all eviction targets are alreadyGone")
  func skipsZeroItemActivityWhenAllEvictionTargetsAlreadyGone() async throws {
    let sandbox = try makeSandbox()
    defer { try? FileManager.default.removeItem(at: sandbox.root) }

    let engine = MockOhMyMacEngine(scenario: .empty, simulatedDelayMs: 0)
    let controller = StubUbiquitousController()
    let service = ICloudEvictionService(
      engine: engine,
      controller: controller,
      iCloudRootURL: sandbox.iCloudRoot,
      cloudStorageRootURL: sandbox.cloudStorageRoot
    )

    let missingPath = sandbox.cloudDocs.appendingPathComponent("AlreadyRemoved/ghost.mov").path
    let report = try await service.evictLocalCopies(paths: [missingPath])
    #expect(report.evictedCount == 0)
    #expect(report.blockedCount == 0)
    #expect(report.failedCount == 0)
    #expect(report.alreadyGoneCount == 1)
    #expect(try engine.listActivities(limit: 10, module: .cloud).isEmpty)
  }
}
