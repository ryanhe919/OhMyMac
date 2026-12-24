// 定义软件清单核心实体、健康状态、实时进度日志、引擎错误及版本比较器
import Foundation

/// 软件安装来源分类
public enum InstallSource: String, Sendable, CaseIterable, Identifiable {
  case appBundle = "app_bundle"
  case appStore = "app_store"
  case homebrewCask = "homebrew_cask"
  case homebrewFormula = "homebrew_formula"
  case system = "system"
  case unknown = "unknown"

  public var id: String { rawValue }

  public var displayName: String {
    switch self {
    case .appBundle: L10n.tr("source.appBundle")
    case .appStore: L10n.tr("source.appStore")
    case .homebrewCask: L10n.tr("source.homebrewCask")
    case .homebrewFormula: L10n.tr("source.homebrewFormula")
    case .system: L10n.tr("source.system")
    case .unknown: L10n.tr("source.unknown")
    }
  }

  public var systemImage: String {
    switch self {
    case .appBundle: "app.dashed"
    case .appStore: "bag.fill"
    case .homebrewCask: "shippingbox.fill"
    case .homebrewFormula: "terminal.fill"
    case .system: "apple.logo"
    case .unknown: "questionmark.app"
    }
  }
}

/// 应用程序或二进制产物的处理器架构类型
public enum BinaryArchitecture: String, Sendable, CaseIterable {
  case appleSilicon
  case intel
  case universal
  case archIndependent
  case unknown

  public var displayName: String {
    switch self {
    case .appleSilicon: L10n.tr("arch.appleSilicon")
    case .intel: L10n.tr("arch.intel")
    case .universal: L10n.tr("arch.universal")
    case .archIndependent: L10n.tr("arch.archIndependent")
    case .unknown: L10n.tr("arch.unknown")
    }
  }
}

/// 应用程序静态代码签名的客观技术校验状态
public enum CodeSignStatus: String, Sendable, CaseIterable, Hashable {
  case signedValid = "signed_valid"
  case adHoc = "ad_hoc"
  case unsigned = "unsigned"
  case brokenSignature = "broken_signature"
  case unknown = "unknown"

  public var displayName: String {
    switch self {
    case .signedValid: L10n.tr("security.codesign.signedValid")
    case .adHoc: L10n.tr("security.codesign.adHoc")
    case .unsigned: L10n.tr("security.codesign.unsigned")
    case .brokenSignature: L10n.tr("security.codesign.brokenSignature")
    case .unknown: L10n.tr("security.codesign.unknown")
    }
  }
}

/// 应用程序的 Apple 公证与系统内置信任状态
public enum NotarizationStatus: String, Sendable, CaseIterable, Hashable {
  case notarized = "notarized"
  case notNotarized = "not_notarized"
  case systemBuiltIn = "system_built_in"
  case unknown = "unknown"

  public var displayName: String {
    switch self {
    case .notarized: L10n.tr("security.notarization.notarized")
    case .notNotarized: L10n.tr("security.notarization.notNotarized")
    case .systemBuiltIn: L10n.tr("security.notarization.systemBuiltIn")
    case .unknown: L10n.tr("security.notarization.unknown")
    }
  }
}

/// 跨功能模块共享的已安装软件领域模型
public struct SoftwareItem: Identifiable, Hashable, Sendable {
  public let id: String
  public let name: String
  public let bundleID: String?
  public let version: String?
  public let bundleVersion: String?
  public let source: InstallSource
  public let installPath: String
  public let resolvedPath: String?
  public let architecture: BinaryArchitecture
  public let diskBytes: UInt64?
  public let isProtected: Bool
  public let brewToken: String?
  public let brewTap: String?
  public let installedOnRequest: Bool?
  public let isPinned: Bool
  public let masAppID: UInt64?
  public let sparkleFeedURL: String?
  public let sparklePublicEDKey: String?
  public let caskZapPaths: [String]
  public let lastUsedEpoch: UInt64?
  public let appGroupIDs: [String]
  public let requiresAdminUpgrade: Bool
  public let codeSignStatus: CodeSignStatus
  public let signingTeamID: String?
  public let notarizationStatus: NotarizationStatus
  public let isLegacy32Bit: Bool

  /// 创建已安装软件领域模型实例
  public init(
    id: String,
    name: String,
    bundleID: String? = nil,
    version: String? = nil,
    bundleVersion: String? = nil,
    source: InstallSource,
    installPath: String,
    resolvedPath: String? = nil,
    architecture: BinaryArchitecture = .unknown,
    diskBytes: UInt64? = nil,
    isProtected: Bool = false,
    brewToken: String? = nil,
    brewTap: String? = nil,
    installedOnRequest: Bool? = nil,
    isPinned: Bool = false,
    masAppID: UInt64? = nil,
    sparkleFeedURL: String? = nil,
    sparklePublicEDKey: String? = nil,
    caskZapPaths: [String] = [],
    lastUsedEpoch: UInt64? = nil,
    appGroupIDs: [String] = [],
    requiresAdminUpgrade: Bool = false,
    codeSignStatus: CodeSignStatus = .unknown,
    signingTeamID: String? = nil,
    notarizationStatus: NotarizationStatus = .unknown,
    isLegacy32Bit: Bool = false
  ) {
    self.id = id
    self.name = name
    self.bundleID = bundleID
    self.version = version
    self.bundleVersion = bundleVersion
    self.source = source
    self.installPath = installPath
    self.resolvedPath = resolvedPath
    self.architecture = architecture
    self.diskBytes = diskBytes
    self.isProtected = isProtected
    self.brewToken = brewToken
    self.brewTap = brewTap
    self.installedOnRequest = installedOnRequest
    self.isPinned = isPinned
    self.masAppID = masAppID
    self.sparkleFeedURL = sparkleFeedURL
    self.sparklePublicEDKey = sparklePublicEDKey
    self.caskZapPaths = caskZapPaths
    self.lastUsedEpoch = lastUsedEpoch
    self.appGroupIDs = appGroupIDs
    self.requiresAdminUpgrade = requiresAdminUpgrade
    self.codeSignStatus = codeSignStatus
    self.signingTeamID = signingTeamID
    self.notarizationStatus = notarizationStatus
    self.isLegacy32Bit = isLegacy32Bit
  }

  public var stableRuleKey: String {
    if let token = brewToken, !token.isEmpty {
      return source == .homebrewFormula
        ? "brew:formula:\(token.lowercased())" : "brew:cask:\(token.lowercased())"
    }
    if let bid = bundleID, !bid.isEmpty {
      return "bundle:\(bid.lowercased())"
    }
    return "path:\(installPath.lowercased())"
  }

  public var isTransitiveFormulaDependency: Bool {
    source == .homebrewFormula && installedOnRequest == false
  }

  public var lastUsedDate: Date? {
    lastUsedEpoch.map { Date(timeIntervalSince1970: TimeInterval($0)) }
  }

  public var isLargeOrUnused: Bool {
    if source == .system || source == .homebrewFormula { return false }
    if let bytes = diskBytes, bytes >= 1_000_000_000 { return true }
    if let used = lastUsedDate {
      return Date().timeIntervalSince(used) >= 90 * 24 * 3600
    }
    return false
  }

  /// 判断当前非系统应用是否已达到或超过指定闲置天数阈值
  public func isUnused(forAtLeastDays days: Int, referenceDate: Date = Date()) -> Bool {
    guard source != .system, source != .homebrewFormula, days > 0, let used = lastUsedDate else {
      return false
    }
    return referenceDate.timeIntervalSince(used) >= TimeInterval(days) * 24 * 3_600
  }

  public var isLegacyArchitecture: Bool {
    if isLegacy32Bit { return true }
    #if arch(arm64)
      return architecture == .intel
    #else
      return false
    #endif
  }

  public var hasObjectiveSignatureRisk: Bool {
    codeSignStatus == .unsigned
      || codeSignStatus == .brokenSignature
      || (notarizationStatus == .notNotarized && source != .system)
  }

  public var isAppBundleCandidate: Bool {
    source != .homebrewFormula && installPath.hasSuffix(".app")
  }

  /// 返回替换安全元数据字段后的软件条目副本
  public func withSecurityMetadata(
    codeSignStatus: CodeSignStatus,
    signingTeamID: String?,
    notarizationStatus: NotarizationStatus
  ) -> SoftwareItem {
    SoftwareItem(
      id: id,
      name: name,
      bundleID: bundleID,
      version: version,
      bundleVersion: bundleVersion,
      source: source,
      installPath: installPath,
      resolvedPath: resolvedPath,
      architecture: architecture,
      diskBytes: diskBytes,
      isProtected: isProtected,
      brewToken: brewToken,
      brewTap: brewTap,
      installedOnRequest: installedOnRequest,
      isPinned: isPinned,
      masAppID: masAppID,
      sparkleFeedURL: sparkleFeedURL,
      sparklePublicEDKey: sparklePublicEDKey,
      caskZapPaths: caskZapPaths,
      lastUsedEpoch: lastUsedEpoch,
      appGroupIDs: appGroupIDs,
      requiresAdminUpgrade: requiresAdminUpgrade,
      codeSignStatus: codeSignStatus,
      signingTeamID: signingTeamID,
      notarizationStatus: notarizationStatus,
      isLegacy32Bit: isLegacy32Bit
    )
  }
}

/// 核心引擎运行时健康状态快照
public struct CoreHealthInfo: Equatable, Sendable {
  public let engineVersion: String
  public let rustTarget: String
  public let hostArch: String
  public let registeredProviders: [String]
  public let uptimeMs: UInt64

  /// 创建引擎运行时健康状态快照
  public init(
    engineVersion: String,
    rustTarget: String,
    hostArch: String,
    registeredProviders: [String],
    uptimeMs: UInt64
  ) {
    self.engineVersion = engineVersion
    self.rustTarget = rustTarget
    self.hostArch = hostArch
    self.registeredProviders = registeredProviders
    self.uptimeMs = uptimeMs
  }
}

/// 扫描或后台任务执行期间上报的实时进度事件
public struct ScanProgressEvent: Equatable, Sendable {
  public let stage: String
  public let message: String
  public let completedSteps: UInt32
  public let totalSteps: UInt32
  public let discoveredCount: UInt32

  /// 创建扫描进度事件实例
  public init(
    stage: String,
    message: String,
    completedSteps: UInt32,
    totalSteps: UInt32,
    discoveredCount: UInt32
  ) {
    self.stage = stage
    self.message = message
    self.completedSteps = completedSteps
    self.totalSteps = totalSteps
    self.discoveredCount = discoveredCount
  }

  public var fractionCompleted: Double {
    guard totalSteps > 0 else { return 0 }
    return min(max(Double(completedSteps) / Double(totalSteps), 0), 1)
  }
}

/// 升级、安装或后台操作期间流式推送的终端日志事件
public struct OperationLogEvent: Identifiable, Equatable, Sendable {
  public let id: UUID
  public let operationID: String
  public let stream: String
  public let line: String
  public let progress: Double?
  public let isFinished: Bool
  public let succeeded: Bool?

  /// 创建操作终端日志事件实例
  public init(
    id: UUID = UUID(),
    operationID: String,
    stream: String,
    line: String,
    progress: Double? = nil,
    isFinished: Bool = false,
    succeeded: Bool? = nil
  ) {
    self.id = id
    self.operationID = operationID
    self.stream = stream
    self.line = line
    self.progress = progress
    self.isFinished = isFinished
    self.succeeded = succeeded
  }
}

/// 执行提权命令时向宿主发起的管理员密码请求事件
public struct SudoPromptRequest: Equatable, Sendable {
  public let operationID: String
  public let prompt: String
  public let attempt: UInt32

  /// 创建管理员密码请求实例
  public init(operationID: String, prompt: String, attempt: UInt32) {
    self.operationID = operationID
    self.prompt = prompt
    self.attempt = attempt
  }
}

/// 核心引擎对外暴露的标准化错误类型
public enum OhMyMacEngineError: LocalizedError, Sendable {
  case protectedPath(String)
  case invalidArgument(String)
  case operationFailed(String)

  public var errorDescription: String? {
    switch self {
    case .protectedPath(let message),
      .invalidArgument(let message),
      .operationFailed(let message):
      return message
    }
  }
}

/// 语义与自然版本号比较工具
public enum VersionComparator {
  /// 版本号分词后的数值或文本片段
  private enum Token: Equatable {
    case num(UInt64)
    case text(String)
  }

  /// 比较两个版本号字符串的先后顺序
  public static func compare(_ lhs: String, _ rhs: String) -> ComparisonResult {
    let a = splitStructured(lhs)
    let b = splitStructured(rhs)

    let mainOrd = compareSegment(a.main, b.main)
    if mainOrd != .orderedSame { return mainOrd }

    let revOrd: ComparisonResult =
      switch (a.rev, b.rev) {
      case (let x?, let y?): compareSegment(x, y)
      case (_?, nil): .orderedDescending
      case (nil, _?): .orderedAscending
      case (nil, nil): .orderedSame
      }
    if revOrd != .orderedSame { return revOrd }

    if let x = a.build, let y = b.build {
      return compareSegment(x, y)
    }
    return .orderedSame
  }

  /// 判断候选版本是否严格高于已安装版本
  public static func isNewer(_ candidate: String, than installed: String) -> Bool {
    compare(candidate, installed) == .orderedDescending
  }

  /// 将版本字符串拆分为主版本、修订段和构建段
  private static func splitStructured(_ raw: String) -> (main: String, rev: String?, build: String?)
  {
    var trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    if trimmed.hasPrefix("v") || trimmed.hasPrefix("V") {
      trimmed = String(trimmed.dropFirst())
    }
    let beforeComma: String
    let build: String?
    if let idx = trimmed.firstIndex(of: ",") {
      beforeComma = String(trimmed[..<idx])
      build = String(trimmed[trimmed.index(after: idx)...]).trimmingCharacters(
        in: .whitespacesAndNewlines)
    } else {
      beforeComma = trimmed
      build = nil
    }
    let main: String
    let rev: String?
    if let idx = beforeComma.firstIndex(of: "_") {
      main = String(beforeComma[..<idx])
      rev = String(beforeComma[beforeComma.index(after: idx)...]).trimmingCharacters(
        in: .whitespacesAndNewlines)
    } else {
      main = beforeComma
      rev = nil
    }
    return (main, rev, build)
  }

  /// 返回预发布标签对应的优先级序号
  private static func prereleaseRank(_ label: String) -> Int? {
    switch label {
    case "dev", "snapshot", "nightly", "canary": return 1
    case "alpha": return 2
    case "beta": return 3
    case "pre", "preview", "eap": return 4
    case "rc": return 5
    default: return nil
    }
  }

  /// 比较两个文本版本片段的先后顺序
  private static func compareTextTokens(_ lhs: String, _ rhs: String) -> ComparisonResult {
    switch (prereleaseRank(lhs), prereleaseRank(rhs)) {
    case (let rx?, let ry?):
      rx == ry ? .orderedSame : (rx < ry ? .orderedAscending : .orderedDescending)
    case (_?, nil):
      .orderedAscending
    case (nil, _?):
      .orderedDescending
    case (nil, nil):
      lhs == rhs ? .orderedSame : (lhs < rhs ? .orderedAscending : .orderedDescending)
    }
  }

  /// 按分段词元顺序比较两个版本号片段
  private static func compareSegment(_ lhs: String, _ rhs: String) -> ComparisonResult {
    let a = tokenize(lhs)
    let b = tokenize(rhs)
    let maxLen = max(a.count, b.count)
    for idx in 0..<maxLen {
      let ta = idx < a.count ? a[idx] : nil
      let tb = idx < b.count ? b[idx] : nil
      let ord: ComparisonResult =
        switch (ta, tb) {
        case (.num(let x)?, .num(let y)?):
          x == y ? .orderedSame : (x < y ? .orderedAscending : .orderedDescending)
        case (.num(let x)?, nil):
          x == 0 ? .orderedSame : .orderedDescending
        case (nil, .num(let y)?):
          y == 0 ? .orderedSame : .orderedAscending
        case (.text(let x)?, .text(let y)?):
          compareTextTokens(x, y)
        case (.num?, .text(let y)?):
          prereleaseRank(y) != nil ? .orderedDescending : .orderedAscending
        case (.text(let x)?, .num?):
          prereleaseRank(x) != nil ? .orderedAscending : .orderedDescending
        case (.text(let x)?, nil):
          prereleaseRank(x) != nil ? .orderedAscending : .orderedDescending
        case (nil, .text(let y)?):
          prereleaseRank(y) != nil ? .orderedDescending : .orderedAscending
        case (nil, nil):
          .orderedSame
        }
      if ord != .orderedSame { return ord }
    }
    return .orderedSame
  }

  /// 将版本片段拆分为数字和文本词元序列
  private static func tokenize(_ raw: String) -> [Token] {
    var tokens: [Token] = []
    var buffer = ""
    var isNum: Bool?

    for scalar in raw.unicodeScalars {
      let isAlnum = CharacterSet.alphanumerics.contains(scalar)
      if isAlnum {
        let digit = CharacterSet.decimalDigits.contains(scalar)
        if isNum != nil && isNum != digit {
          flushToken(buffer: &buffer, isNum: isNum, into: &tokens)
        }
        isNum = digit
        buffer.unicodeScalars.append(scalar)
      } else {
        flushToken(buffer: &buffer, isNum: isNum, into: &tokens)
        isNum = nil
      }
    }
    flushToken(buffer: &buffer, isNum: isNum, into: &tokens)
    return tokens
  }

  /// 将缓冲区中的当前词元写入结果数组并重置缓冲
  private static func flushToken(buffer: inout String, isNum: Bool?, into tokens: inout [Token]) {
    guard !buffer.isEmpty else { return }
    if isNum == true, let number = UInt64(buffer) {
      tokens.append(.num(number))
    } else {
      tokens.append(.text(buffer.lowercased()))
    }
    buffer.removeAll(keepingCapacity: true)
  }
}
