// 验证 ICloudEvictionService 六重安全驱逐护栏与显式云端删除二次确认门禁的对抗性测试。

import Foundation
import Testing

@testable import OhMyMacCore

/// 记录驱逐与废纸篓调用并按路径返回可控 iCloud 同步状态的测试替身控制器。
private final class StubUbiquitousController: UbiquitousFileControlling, @unchecked Sendable {
  private let lock = NSLock()
  private var statuses: [String: UbiquitousItemStatus] = [:]
  private var probeErrors: [String: String] = [:]
  private var evictedPaths: [String] = []
  private var trashedPaths: [String] = []

  /// 为指定绝对路径注册模拟 iCloud 同步状态响应。
  func setStatus(_ status: UbiquitousItemStatus, forPath path: String) {
    lock.withLock { statuses[path] = status }
  }

  /// 为指定绝对路径注册状态探测异常。
  func setProbeError(_ message: String, forPath path: String) {
    lock.withLock { probeErrors[path] = message }
  }

  /// 返回已放行调用驱逐与废纸篓的绝对路径快照。
  func recordedCalls() -> (evicted: [String], trashed: [String]) {
    lock.withLock { (evictedPaths, trashedPaths) }
  }

  /// 返回指定路径的模拟 iCloud 资源状态或抛出预设探测错误。
  func ubiquitousStatus(at url: URL) throws -> UbiquitousItemStatus {
    let key = url.path
    if let err = lock.withLock({ probeErrors[key] }) {
      throw OhMyMacEngineError.operationFailed(err)
    }
    if let status = lock.withLock({ statuses[key] }) {
      return status
    }
    return UbiquitousItemStatus(
      isUbiquitousItem: nil,
      isUploaded: nil,
      hasUnresolvedConflicts: nil,
      uploadingErrorDescription: nil,
      downloadState: .unknown
    )
  }

  /// 记录驱逐调用并验证不会在被阻断场景下触发。
  func evictUbiquitousItem(at url: URL) throws {
    lock.withLock { evictedPaths.append(url.path) }
  }

  /// 记录废纸篓调用并返回模拟移入后的废纸篓目标地址。
  func trashItem(at url: URL) throws -> URL {
    lock.withLock { trashedPaths.append(url.path) }
    try FileManager.default.removeItem(at: url)
    return URL(fileURLWithPath: "/Users/demo/.Trash/\(url.lastPathComponent)")
  }
}

/// 覆盖 iCloud Drive 安全驱逐六重不变量与废纸篓显式确认门禁的安全对抗测试套件。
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

  /// 构造通过全部六重安全校验的标准已上传本地 iCloud 文件状态。
  private func safeUploadedStatus() -> UbiquitousItemStatus {
    UbiquitousItemStatus(
      isUbiquitousItem: true,
      isUploaded: true,
      hasUnresolvedConflicts: false,
      uploadingErrorDescription: nil,
      downloadState: .current
    )
  }

  /// 构造覆盖全部非安全 iCloud 同步状态矩阵的对抗测试用例列表。
  private func unsafeUbiquitousTestCases()
    -> [(name: String, status: UbiquitousItemStatus, expected: CloudEvictBlockReason)]
  {
    [
      (
        "pending_upload.mov",
        UbiquitousItemStatus(
          isUbiquitousItem: true,
          isUploaded: false,
          hasUnresolvedConflicts: false,
          uploadingErrorDescription: nil,
          downloadState: .current
        ),
        .notUploaded
      ),
      (
        "nil_uploaded.mov",
        UbiquitousItemStatus(
          isUbiquitousItem: true,
          isUploaded: nil,
          hasUnresolvedConflicts: false,
          uploadingErrorDescription: nil,
          downloadState: .current
        ),
        .notUploaded
      ),
      (
        "conflict.pages",
        UbiquitousItemStatus(
          isUbiquitousItem: true,
          isUploaded: true,
          hasUnresolvedConflicts: true,
          uploadingErrorDescription: nil,
          downloadState: .current
        ),
        .unresolvedConflicts
      ),
      (
        "nil_conflict.pages",
        UbiquitousItemStatus(
          isUbiquitousItem: true,
          isUploaded: true,
          hasUnresolvedConflicts: nil,
          uploadingErrorDescription: nil,
          downloadState: .current
        ),
        .unresolvedConflicts
      ),
      (
        "upload_error.zip",
        UbiquitousItemStatus(
          isUbiquitousItem: true,
          isUploaded: true,
          hasUnresolvedConflicts: false,
          uploadingErrorDescription: "Quota exceeded",
          downloadState: .current
        ),
        .uploadingError("Quota exceeded")
      ),
      (
        "not_ubiquitous.bin",
        UbiquitousItemStatus(
          isUbiquitousItem: false,
          isUploaded: true,
          hasUnresolvedConflicts: false,
          uploadingErrorDescription: nil,
          downloadState: .current
        ),
        .notUbiquitousItem
      ),
      (
        "already_evicted.pdf",
        UbiquitousItemStatus(
          isUbiquitousItem: true,
          isUploaded: true,
          hasUnresolvedConflicts: false,
          uploadingErrorDescription: nil,
          downloadState: .notDownloaded
        ),
        .alreadyEvicted
      ),
    ]
  }

  /// 验证未上传、状态缺失、存在冲突、上传错误、非 iCloud 项及已驱逐文件均被严格禁止驱逐。
  @Test("Refuses eviction when isUploaded false/nil, conflicts, upload errors, or non-ubiquitous")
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

    let cases = unsafeUbiquitousTestCases()
    var paths: [String] = []
    for item in cases {
      let url = sandbox.cloudDocs.appendingPathComponent(item.name)
      try writeSolidFile(at: url)
      controller.setStatus(item.status, forPath: url.path)
      paths.append(url.path)
    }

    let report = await service.evictLocalCopies(paths: paths)
    #expect(report.evictedCount == 0)
    #expect(report.blockedCount == UInt32(cases.count))
    #expect(report.failedCount == 0)
    #expect(report.totalReclaimedBytes == 0)
    #expect(controller.recordedCalls().evicted.isEmpty)

    for (index, item) in cases.enumerated() {
      #expect(report.outcomes[index].succeeded == false)
      #expect(report.outcomes[index].blockedReason == item.expected)
    }
  }

  /// 验证容器外路径、CloudStorage 路径、顶级容器根与任意层级符号链接均被安全驱逐护栏拒绝。
  @Test("Refuses eviction outside Mobile Documents, inside CloudStorage, roots, and symlinks")
  func refusesEvictionForContainmentViolationsAndSymlinks() async throws {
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

    let outsideFile = sandbox.root.appendingPathComponent("Outside.bin")
    try writeSolidFile(at: outsideFile)
    controller.setStatus(safeUploadedStatus(), forPath: outsideFile.path)

    let gdriveFile = sandbox.cloudStorageRoot
      .appendingPathComponent("GoogleDrive-test@example.com/Doc.pdf")
    try writeSolidFile(at: gdriveFile)
    controller.setStatus(safeUploadedStatus(), forPath: gdriveFile.path)

    let leafSymlink = sandbox.cloudDocs.appendingPathComponent("LeafSymlink.bin")
    try FileManager.default.createSymbolicLink(
      atPath: leafSymlink.path,
      withDestinationPath: outsideFile.path
    )
    controller.setStatus(safeUploadedStatus(), forPath: leafSymlink.path)

    let dirOutside = sandbox.root.appendingPathComponent("ExternalDir", isDirectory: true)
    let insideExternal = dirOutside.appendingPathComponent("Secret.dat")
    try writeSolidFile(at: insideExternal)
    let parentSymlinkDir = sandbox.cloudDocs.appendingPathComponent("LinkedFolder")
    try FileManager.default.createSymbolicLink(
      atPath: parentSymlinkDir.path,
      withDestinationPath: dirOutside.path
    )
    let viaParentSymlink = parentSymlinkDir.appendingPathComponent("Secret.dat")
    controller.setStatus(safeUploadedStatus(), forPath: viaParentSymlink.path)

    #expect(
      service.inspectEvictionSafety(path: outsideFile.path).blockReason == .outsideICloudDrive)
    #expect(service.inspectEvictionSafety(path: gdriveFile.path).blockReason == .outsideICloudDrive)
    #expect(
      service.inspectEvictionSafety(path: sandbox.cloudDocs.path).blockReason == .protectedPath)
    #expect(service.inspectEvictionSafety(path: leafSymlink.path).blockReason == .symlinkDetected)
    #expect(
      service.inspectEvictionSafety(path: viaParentSymlink.path).blockReason == .symlinkDetected)
    #expect(
      service.inspectEvictionSafety(path: "/System/Applications/Safari.app").blockReason
        == .protectedPath)

    let report = await service.evictLocalCopies(paths: [
      outsideFile.path,
      gdriveFile.path,
      sandbox.cloudDocs.path,
      leafSymlink.path,
      viaParentSymlink.path,
    ])
    #expect(report.evictedCount == 0)
    #expect(report.blockedCount == 5)
    #expect(controller.recordedCalls().evicted.isEmpty)
  }

  /// 验证仅当全部六重不变量满足时才放行本地驱逐并准确记录活动历史释放字节数。
  @Test("Allows eviction only when all 6 invariants hold and records activity")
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

    let report = await service.evictLocalCopies(paths: [safeFile.path])
    #expect(report.evictedCount == 1)
    #expect(report.blockedCount == 0)
    #expect(report.failedCount == 0)
    #expect(report.totalReclaimedBytes >= 32_768)
    #expect(controller.recordedCalls().evicted == [safeFile.path])

    let activities = try engine.listActivities(limit: 10, module: .cloud)
    #expect(activities.count == 1)
    #expect(activities[0].action == "evict_icloud_local")
    #expect(activities[0].status == .succeeded)
    #expect(activities[0].reclaimedBytes == report.totalReclaimedBytes)
  }

  /// 验证彻底删除入口在缺少显式二次确认时硬拒绝，确认后仍拦截根容器与符号链接。
  @Test("Hard-refuses unconfirmed cloud delete and guards roots and symlinks on confirmed delete")
  func trashCloudItemsRequiresExplicitConfirmationAndGuardsRoots() async throws {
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

    let validTarget = sandbox.cloudDocs.appendingPathComponent("OldBackup.zip")
    try writeSolidFile(at: validTarget, byteCount: 16_384)

    var unconfirmedRejected = false
    do {
      _ = try await service.trashCloudItems(
        paths: [validTarget.path],
        confirmedCloudDelete: false
      )
    } catch OhMyMacEngineError.invalidArgument {
      unconfirmedRejected = true
    }
    #expect(unconfirmedRejected)
    #expect(controller.recordedCalls().trashed.isEmpty)
    #expect(FileManager.default.fileExists(atPath: validTarget.path))

    let gdriveMount = sandbox.cloudStorageRoot.appendingPathComponent(
      "GoogleDrive-test@example.com")
    let symlinkTarget = sandbox.cloudDocs.appendingPathComponent("BadLink.zip")
    try FileManager.default.createSymbolicLink(
      atPath: symlinkTarget.path,
      withDestinationPath: validTarget.path
    )

    let report = try await service.trashCloudItems(
      paths: [gdriveMount.path, symlinkTarget.path, validTarget.path],
      confirmedCloudDelete: true
    )
    #expect(report.trashedCount == 1)
    #expect(report.failedCount == 2)
    #expect(controller.recordedCalls().trashed == [validTarget.path])

    let activities = try engine.listActivities(limit: 10, module: .cloud)
    #expect(activities.count == 1)
    #expect(activities[0].action == "trash_cloud_items")
    #expect(activities[0].status == .partial)
  }
}
