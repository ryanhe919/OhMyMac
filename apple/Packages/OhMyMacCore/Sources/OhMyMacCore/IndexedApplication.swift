// 使用本机 Spotlight 索引补全软件条目的应用元数据与最近使用时间
import CoreServices
import Foundation

extension SoftwareItem {
  /// 读取本地 Spotlight 索引并补全当前应用条目的缺失展示字段
  func withIndexedApplicationInfo() -> SoftwareItem {
    guard
      source == .appBundle || source == .appStore || source == .system || source == .homebrewCask,
      installPath.hasSuffix(".app"),
      let item = MDItemCreate(kCFAllocatorDefault, installPath as CFString)
    else { return self }
    let fields = [
      "kMDItemVersion", "kMDItemCFBundleIdentifier",
      "kMDItemExecutableArchitectures", "kMDItemPhysicalSize",
      "kMDItemLastUsedDate",
    ]
    guard let attributes = MDItemCopyAttributes(item, fields as CFArray) as? [String: Any]
    else { return self }
    return fillingMissingFields(from: attributes)
  }

  /// 将 Spotlight 属性字典中的版本、架构、体积与最近使用时间合并到当前条目
  func fillingMissingFields(from attributes: [String: Any]) -> SoftwareItem {
    let slices = attributes["kMDItemExecutableArchitectures"] as? [String] ?? []
    let arm = slices.contains { $0.hasPrefix("arm64") }
    let intel = slices.contains { $0.hasPrefix("x86_64") || $0 == "i386" }
    let indexedArchitecture: BinaryArchitecture =
      switch (arm, intel) {
      case (true, true): .universal
      case (true, false): .appleSilicon
      case (false, true): .intel
      default: .unknown
      }
    let physicalSize = (attributes["kMDItemPhysicalSize"] as? NSNumber)
      .flatMap { UInt64(exactly: $0.int64Value) }
    let indexedLastUsed: UInt64? = (attributes["kMDItemLastUsedDate"] as? Date)
      .flatMap { $0.timeIntervalSince1970 > 0 ? UInt64($0.timeIntervalSince1970) : nil }

    return SoftwareItem(
      id: id,
      name: name,
      bundleID: bundleID ?? (attributes["kMDItemCFBundleIdentifier"] as? String),
      version: version ?? (attributes["kMDItemVersion"] as? String),
      bundleVersion: bundleVersion,
      source: source,
      installPath: installPath,
      resolvedPath: resolvedPath,
      architecture: architecture == .unknown ? indexedArchitecture : architecture,
      diskBytes: diskBytes ?? physicalSize,
      isProtected: isProtected,
      brewToken: brewToken,
      brewTap: brewTap,
      installedOnRequest: installedOnRequest,
      isPinned: isPinned,
      masAppID: masAppID,
      sparkleFeedURL: sparkleFeedURL,
      sparklePublicEDKey: sparklePublicEDKey,
      caskZapPaths: caskZapPaths,
      lastUsedEpoch: indexedLastUsed ?? lastUsedEpoch,
      appGroupIDs: appGroupIDs,
      requiresAdminUpgrade: requiresAdminUpgrade,
      codeSignStatus: codeSignStatus,
      signingTeamID: signingTeamID,
      notarizationStatus: notarizationStatus,
      isLegacy32Bit: isLegacy32Bit
    )
  }
}
