// 提供 Sparkle 更新器的安装包元数据防降级校验、Gatekeeper 评估、ZIP 中央目录预检与解压配额看门狗。

import Foundation
import Synchronization

extension SparkleUpdaterService {
  static let maxExtractedBytes: UInt64 = 6 * 1024 * 1024 * 1024  // 第三方应用归档与 DMG 解压体积上限（6 GiB）
  static let maxZipEntries = 100_000  // ZIP 归档允许包含的最大条目数上限
  static let pkgCheckTimeoutSeconds: TimeInterval = 15  // pkgutil 与 spctl 校验最大超时秒数
  private static let maxMetadataXMLBytes = 1_048_576  // 单个 .pkg 元数据 XML 文件读取上限（1 MiB）
  private static let maxXarMetadataEntries = 64  // 单个 .pkg 允许提取的元数据 XML 文件个数上限

  /// 记录从 .pkg 归档元数据 XML 中提取的包标识与版本号集合。
  struct PkgMetadataSummary: Sendable {
    let bundleIDs: [String]
    let versions: [String]
  }

  /// 在指定超时与受控最小环境变量下同步执行系统校验工具并在超时时强制终止。
  static func runBoundedProcess(
    _ executable: String,
    arguments: [String],
    timeoutSeconds: TimeInterval = pkgCheckTimeoutSeconds,
    environment: [String: String]? = [
      "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
      "LC_ALL": "C",
    ]
  ) -> ProcessResult {
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = arguments
    if let environment {
      proc.environment = environment
    }
    proc.standardInput = FileHandle.nullDevice
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe
    do {
      try proc.run()
    } catch {
      return ProcessResult(exitCode: -1, stdout: "", stderr: error.localizedDescription)
    }

    let group = DispatchGroup()
    let outBox = Mutex<Data>(Data())
    let errBox = Mutex<Data>(Data())
    group.enter()
    DispatchQueue.global(qos: .utility).async {
      let data = outPipe.fileHandleForReading.readDataToEndOfFile()
      outBox.withLock { $0 = data }
      group.leave()
    }
    group.enter()
    DispatchQueue.global(qos: .utility).async {
      let data = errPipe.fileHandleForReading.readDataToEndOfFile()
      errBox.withLock { $0 = data }
      group.leave()
    }

    let deadline = Date().addingTimeInterval(max(timeoutSeconds, 1))
    var timedOut = false
    while proc.isRunning {
      if Date() >= deadline {
        timedOut = true
        proc.terminate()
        break
      }
      Thread.sleep(forTimeInterval: 0.05)
    }
    proc.waitUntilExit()
    group.wait()

    if timedOut {
      return ProcessResult(exitCode: -2, stdout: "", stderr: "Process timed out")
    }
    return ProcessResult(
      exitCode: proc.terminationStatus,
      stdout: String(decoding: outBox.withLock { $0 }, as: UTF8.self),
      stderr: String(decoding: errBox.withLock { $0 }, as: UTF8.self)
    )
  }

  /// 通过 /usr/bin/xar 仅提取 Distribution 与 PackageInfo 元数据（绝不解压 Payload）以校验包名与版本。
  static func inspectPkgMetadata(at pkgURL: URL) -> PkgMetadataSummary {
    let listRes = runBoundedProcess("/usr/bin/xar", arguments: ["-tf", pkgURL.path])
    guard listRes.exitCode == 0 else {
      return PkgMetadataSummary(bundleIDs: [], versions: [])
    }
    let metadataEntries = listRes.stdout
      .split(whereSeparator: \.isNewline)
      .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
      .filter { entry in
        guard !entry.isEmpty, !entry.hasPrefix("/"), !entry.contains("..") else { return false }
        let leaf = URL(fileURLWithPath: entry).lastPathComponent
        return leaf == "Distribution" || leaf == "PackageInfo"
      }
    guard !metadataEntries.isEmpty else {
      return PkgMetadataSummary(bundleIDs: [], versions: [])
    }
    let selectedEntries = Array(metadataEntries.prefix(maxXarMetadataEntries))
    let metaDir = FileManager.default.temporaryDirectory
      .appendingPathComponent("omm-pkgmeta-\(UUID().uuidString)", isDirectory: true)
    do {
      try FileManager.default.createDirectory(
        at: metaDir,
        withIntermediateDirectories: true,
        attributes: [.posixPermissions: 0o700]
      )
    } catch {
      return PkgMetadataSummary(bundleIDs: [], versions: [])
    }
    defer { try? FileManager.default.removeItem(at: metaDir) }

    var extractArgs = ["-xf", pkgURL.path, "-C", metaDir.path]
    extractArgs.append(contentsOf: selectedEntries)
    let extractRes = runBoundedProcess("/usr/bin/xar", arguments: extractArgs)
    guard extractRes.exitCode == 0 else {
      return PkgMetadataSummary(bundleIDs: [], versions: [])
    }

    var bundleIDs: [String] = []
    var versions: [String] = []
    for relPath in selectedEntries {
      guard
        let payload = POSIXPrivilegedPathInspector.readBoundedRegularFile(
          relativePath: relPath,
          insideDirectory: metaDir.path,
          maxBytes: maxMetadataXMLBytes
        )
      else {
        continue
      }
      let xmlText = String(decoding: payload.data, as: UTF8.self)
      extractPkgXMLAttributes(from: xmlText, bundleIDs: &bundleIDs, versions: &versions)
    }
    return PkgMetadataSummary(bundleIDs: bundleIDs, versions: versions)
  }

  /// 调用受控超时的 spctl 评估系统安装包是否满足 macOS Gatekeeper 安装策略。
  static func verifyPkgGatekeeperAssessment(at pkgURL: URL) -> String? {
    let res = runBoundedProcess(
      "/usr/sbin/spctl",
      arguments: ["--assess", "--type", "install", pkgURL.path],
      timeoutSeconds: pkgCheckTimeoutSeconds
    )
    guard res.exitCode == 0 else {
      let detail = res.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
      return "安装包（\(pkgURL.lastPathComponent)）未通过 macOS Gatekeeper 评估：\(detail)"
    }
    return nil
  }

  /// 通过 unzip -Zt 快速预检 ZIP 中央目录的未压缩总体积与条目数，拦截压缩炸弹。
  static func precheckZipCentralDirectory(
    at zipURL: URL,
    maxUncompressedBytes: UInt64 = maxExtractedBytes,
    maxEntries: Int = maxZipEntries
  ) throws {
    let res = runBoundedProcess(
      "/usr/bin/unzip",
      arguments: ["-Zt", zipURL.path],
      timeoutSeconds: 10
    )
    guard res.exitCode == 0 else { return }
    let text = res.stdout
    if let match = parseZipSummaryLine(text) {
      if match.fileCount > maxEntries {
        throw NSError(
          domain: "OhMyMac.SparkleUpdater",
          code: -1031,
          userInfo: [NSLocalizedDescriptionKey: "ZIP 归档条目数量超过安全上限（\(maxEntries)）"]
        )
      }
      if match.uncompressedBytes > maxUncompressedBytes {
        throw NSError(
          domain: "OhMyMac.SparkleUpdater",
          code: -1032,
          userInfo: [NSLocalizedDescriptionKey: "ZIP 归档解压后体积超过安全上限，已拦截"]
        )
      }
    }
  }

  /// 执行受任务取消追踪与解压目录体积配额看门狗保护的归档解包或拷贝子进程。
  func runTrackedProcessWithSizeQuota(
    operationID: String,
    executable: String,
    arguments: [String],
    watchDirectory: URL,
    maxBytes: UInt64 = maxExtractedBytes
  ) -> ProcessResult {
    if isCancelled(operationID) {
      return ProcessResult(exitCode: -1, stdout: "", stderr: "Cancelled")
    }
    let proc = Process()
    proc.executableURL = URL(fileURLWithPath: executable)
    proc.arguments = arguments
    proc.standardInput = FileHandle.nullDevice
    let outPipe = Pipe()
    let errPipe = Pipe()
    proc.standardOutput = outPipe
    proc.standardError = errPipe

    do {
      try proc.run()
    } catch {
      return ProcessResult(exitCode: -1, stdout: "", stderr: error.localizedDescription)
    }
    activeProcesses.withLock { $0[operationID] = proc }
    defer { _ = activeProcesses.withLock { $0.removeValue(forKey: operationID) } }

    let group = DispatchGroup()
    let outBox = Mutex<Data>(Data())
    let errBox = Mutex<Data>(Data())
    group.enter()
    DispatchQueue.global(qos: .utility).async {
      let data = outPipe.fileHandleForReading.readDataToEndOfFile()
      outBox.withLock { $0 = data }
      group.leave()
    }
    group.enter()
    DispatchQueue.global(qos: .utility).async {
      let data = errPipe.fileHandleForReading.readDataToEndOfFile()
      errBox.withLock { $0 = data }
      group.leave()
    }

    var exceededQuota = false
    while proc.isRunning {
      if isCancelled(operationID) {
        proc.terminate()
        break
      }
      if MacOSAppUpdateInstaller.directoryAllocatedBytes(
        at: watchDirectory,
        stopThreshold: maxBytes
      ) > maxBytes {
        exceededQuota = true
        proc.terminate()
        break
      }
      Thread.sleep(forTimeInterval: 0.25)
    }
    proc.waitUntilExit()
    group.wait()

    if exceededQuota {
      return ProcessResult(
        exitCode: -2,
        stdout: "",
        stderr: "归档解压体积超过安全上限（6 GB），已强制中止"
      )
    }
    return ProcessResult(
      exitCode: proc.terminationStatus,
      stdout: String(decoding: outBox.withLock { $0 }, as: UTF8.self),
      stderr: String(decoding: errBox.withLock { $0 }, as: UTF8.self)
    )
  }

  /// 从 Distribution 与 PackageInfo XML 文本中提取 bundle-id/identifier 与版本号属性。
  private static func extractPkgXMLAttributes(
    from xml: String,
    bundleIDs: inout [String],
    versions: inout [String]
  ) {
    let patterns: [(String, Bool)] = [
      ("(?i)\\b(?:CFBundleIdentifier|id|identifier)=\"([^\"]{2,180})\"", true),
      ("(?i)\\b(?:CFBundleShortVersionString|version)=\"([0-9][0-9A-Za-z._-]{0,60})\"", false),
    ]
    let fullRange = NSRange(xml.startIndex..<xml.endIndex, in: xml)
    for (pattern, isBundleID) in patterns {
      guard let regex = try? NSRegularExpression(pattern: pattern) else { continue }
      for match in regex.matches(in: xml, range: fullRange) {
        guard match.numberOfRanges >= 2, let r = Range(match.range(at: 1), in: xml) else {
          continue
        }
        let val = String(xml[r]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard !val.isEmpty else { continue }
        if isBundleID {
          if !bundleIDs.contains(val) { bundleIDs.append(val) }
        } else if !versions.contains(val) {
          versions.append(val)
        }
      }
    }
  }

  /// 解析 `unzip -Zt` 汇总行中的文件总数与未压缩总字节数。
  private static func parseZipSummaryLine(
    _ output: String
  ) -> (fileCount: Int, uncompressedBytes: UInt64)? {
    let pattern = "([0-9]+)\\s+files?,\\s+([0-9]+)\\s+bytes\\s+uncompressed"
    guard let regex = try? NSRegularExpression(pattern: pattern, options: [.caseInsensitive]) else {
      return nil
    }
    let range = NSRange(output.startIndex..<output.endIndex, in: output)
    guard let match = regex.firstMatch(in: output, range: range),
      match.numberOfRanges >= 3,
      let countRange = Range(match.range(at: 1), in: output),
      let bytesRange = Range(match.range(at: 2), in: output),
      let count = Int(output[countRange]),
      let bytes = UInt64(output[bytesRange])
    else {
      return nil
    }
    return (count, bytes)
  }
}
