// 定义最小权限白名单特权 XPC 协议、离散受控命令模型、常量标识与安全编码响应对象。

import Foundation

/// 集中维护特权 XPC 助手的 Mach 服务名、LaunchDaemon 清单名、协议版本与边界阈值常量。
public enum PrivilegedHelperConstants {
  public static let machServiceName = "dev.ohmymac.app.helper"  // 特权助手 Mach XPC 服务名称
  public static let daemonPlistName = "dev.ohmymac.app.helper.plist"  // SMAppService 守护进程清单文件名
  public static let appBundleIdentifier = "dev.ohmymac.app"  // 受信任主应用的 Bundle Identifier
  public static let helperBundleIdentifier = "dev.ohmymac.app.helper"  // 特权助手自身的 Bundle Identifier
  public static let helperBinaryRelativePath =  // 应用包内特权助手二进制相对路径
    "Contents/Library/HelperTools/OhMyMacPrivilegedHelper"
  public static let daemonPlistRelativePath =  // 应用包内 LaunchDaemon 清单相对路径
    "Contents/Library/LaunchDaemons/dev.ohmymac.app.helper.plist"
  public static let protocolVersion = 1  // 当前白名单 XPC 协议版本号
  public static let fallbackHelperVersion = "0.1.0"  // 无法读取内嵌 Info.plist 时的回退构建版本号
  public static let minThinSnapshotBytes: UInt64 = 1_048_576  // 快照瘦身允许的最小回收字节数（1 MiB）
  public static let maxThinSnapshotBytes: UInt64 = 1_099_511_627_776  // 快照瘦身允许的最大回收字节数（1 TiB）
  public static let minThinSnapshotUrgency = 1  // 快照瘦身允许的最小紧急度级别
  public static let maxThinSnapshotUrgency = 4  // 快照瘦身允许的最大紧急度级别

  /// 从当前二进制内嵌 Info.plist 动态读取助手版本号并在缺失时回退至默认版本。
  public static var helperVersion: String {
    if let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString")
      as? String,
      !version.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    {
      return version
    }
    return fallbackHelperVersion
  }
}

/// 枚举经安全审计并严格白名单化的五项离散特权操作能力。
public enum PrivilegedCapability: String, CaseIterable, Identifiable, Sendable, Equatable, Hashable,
  Codable
{
  case flushDNS = "flush_dns"
  case purgeRAM = "purge_ram"
  case thinSnapshots = "thin_snapshots"
  case launchctlDaemon = "launchctl_daemon"
  case trashRootOwnedPath = "trash_root_owned_path"

  public var id: String { rawValue }

  /// 返回对应特权能力的 SF Symbol 图标名称。
  public var systemImage: String {
    switch self {
    case .flushDNS:
      return "network"
    case .purgeRAM:
      return "memorychip"
    case .thinSnapshots:
      return "clock.arrow.circlepath"
    case .launchctlDaemon:
      return "gearshape.2"
    case .trashRootOwnedPath:
      return "trash"
    }
  }
}

/// 枚举特权助手允许对第三方系统守护进程执行的 launchctl 子动作。
public enum PrivilegedLaunchctlAction: String, CaseIterable, Sendable, Equatable, Hashable, Codable
{
  case enable = "enable"
  case disable = "disable"
  case bootout = "bootout"
}

/// 描述经严格类型约束的五项离散特权命令载荷（严禁任意 Shell 字符串）。
public enum PrivilegedWhitelistedCommand: Sendable, Equatable, Hashable, Codable {
  case flushDNS
  case purgeRAM
  case thinSnapshots(bytesToFree: UInt64, urgency: Int)
  case launchctlDaemon(action: PrivilegedLaunchctlAction, label: String, plistPath: String)
  case trashRootOwnedPath(path: String)

  /// 返回当前命令对应的白名单能力枚举项。
  public var capability: PrivilegedCapability {
    switch self {
    case .flushDNS:
      return .flushDNS
    case .purgeRAM:
      return .purgeRAM
    case .thinSnapshots:
      return .thinSnapshots
    case .launchctlDaemon:
      return .launchctlDaemon
    case .trashRootOwnedPath:
      return .trashRootOwnedPath
    }
  }
}

/// 描述特权命令在客户端预检或服务端强制校验时被拒绝的具体安全原因。
public enum PrivilegedHelperValidationFailure: String, Error, Sendable, Equatable, Hashable, Codable
{
  case thinSnapshotsBytesOutOfRange
  case thinSnapshotsUrgencyOutOfRange
  case invalidLaunchctlAction
  case invalidDaemonLabel
  case protectedDaemonLabel
  case daemonPlistLabelMismatch
  case daemonPlistProgramProtected
  case daemonPlistInvalidFormat
  case daemonPlistTooLarge
  case invalidPathSyntax
  case nonAbsolutePath
  case pathTraversalDetected
  case symlinkDetected
  case blockedSystemPath
  case pathOutsideAllowlist
  case protectedAppleApplication
  case protectedSelfResource
  case daemonPlistDepthInvalid
  case daemonPlistNotRegularFile
  case nonRootOwnedPath
  case writableParentDirectory
  case sipRestrictedPath
  case targetPathNotFound
  case externalSafetyGuardRejected
}

/// 描述特权助手健康检查响应的版本与受支持白名单能力清单。
public struct PrivilegedHelperHealthInfo: Sendable, Equatable, Codable {
  public let protocolVersion: Int
  public let helperVersion: String
  public let capabilities: [PrivilegedCapability]

  /// 初始化特权助手健康检查响应值模型。
  public init(
    protocolVersion: Int,
    helperVersion: String,
    capabilities: [PrivilegedCapability]
  ) {
    self.protocolVersion = protocolVersion
    self.helperVersion = helperVersion
    self.capabilities = capabilities
  }
}

/// 描述单项离散特权命令执行结果的不可变值类型输出。
public struct PrivilegedHelperCommandOutput: Sendable, Equatable, Codable {
  public let succeeded: Bool
  public let exitCode: Int32
  public let detail: String
  public let trashedPath: String?

  /// 初始化特权命令执行输出值模型。
  public init(
    succeeded: Bool,
    exitCode: Int32 = 0,
    detail: String = "",
    trashedPath: String? = nil
  ) {
    self.succeeded = succeeded
    self.exitCode = exitCode
    self.detail = detail
    self.trashedPath = trashedPath
  }
}

/// 跨进程 XPC 传输使用的 NSSecureCoding 结构化执行回执对象。
@objc(OHMPrivilegedHelperReply)
public final class PrivilegedHelperReply: NSObject, NSSecureCoding, @unchecked Sendable {
  public static let supportsSecureCoding = true  // 启用 NSSecureCoding 防止反序列化类型混淆攻击
  private static let succeededKey = "succeeded"  // 编码执行成功标记的键名
  private static let exitCodeKey = "exitCode"  // 编码进程退出码的键名
  private static let detailKey = "detail"  // 编码结构化结果描述的键名
  private static let trashedPathKey = "trashedPath"  // 编码废纸篓归档路径的键名

  public let succeeded: Bool
  public let exitCode: Int32
  public let detail: String
  public let trashedPath: String?

  /// 使用执行状态、退出码、描述信息与可选废纸篓路径初始化回执对象。
  public init(
    succeeded: Bool,
    exitCode: Int32 = 0,
    detail: String = "",
    trashedPath: String? = nil
  ) {
    self.succeeded = succeeded
    self.exitCode = exitCode
    self.detail = detail
    self.trashedPath = trashedPath
    super.init()
  }

  /// 从安全归档解码器还原 XPC 回执对象。
  public required init?(coder: NSCoder) {
    self.succeeded = coder.decodeBool(forKey: Self.succeededKey)
    self.exitCode = coder.decodeInt32(forKey: Self.exitCodeKey)
    self.detail =
      coder.decodeObject(of: NSString.self, forKey: Self.detailKey) as String? ?? ""
    self.trashedPath =
      coder.decodeObject(of: NSString.self, forKey: Self.trashedPathKey) as String?
    super.init()
  }

  /// 将 XPC 回执对象安全编码写入归档器。
  public func encode(with coder: NSCoder) {
    coder.encode(succeeded, forKey: Self.succeededKey)
    coder.encode(exitCode, forKey: Self.exitCodeKey)
    coder.encode(detail as NSString, forKey: Self.detailKey)
    if let trashedPath {
      coder.encode(trashedPath as NSString, forKey: Self.trashedPathKey)
    }
  }

  /// 将 Objective-C 安全编码回执转换为纯 Swift 值类型输出。
  public func toCommandOutput() -> PrivilegedHelperCommandOutput {
    PrivilegedHelperCommandOutput(
      succeeded: succeeded,
      exitCode: exitCode,
      detail: detail,
      trashedPath: trashedPath
    )
  }
}

/// 暴露给主应用调用的最小权限白名单 XPC 协议（严禁任意 Shell 执行入口）。
@objc(OHMPrivilegedHelperXPCProtocol)
public protocol PrivilegedHelperXPCProtocol {
  /// 查询特权助手当前协议版本、构建版本与已启用白名单能力列表。
  func queryHealth(reply: @escaping @Sendable (Int, String, [String]) -> Void)
  /// 刷新系统 DNS 缓存并向 mDNSResponder 发送重载信号。
  func flushDNS(reply: @escaping @Sendable (PrivilegedHelperReply) -> Void)
  /// 回收系统非活跃磁盘缓存以释放可用内存。
  func purgeRAM(reply: @escaping @Sendable (PrivilegedHelperReply) -> Void)
  /// 按强校验的回收字节数与紧急度瘦身本地 Time Machine 快照。
  func thinSnapshots(
    bytesToFree: UInt64,
    urgency: Int,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  )
  /// 对经白名单校验的第三方 LaunchDaemon 执行 enable、disable 或 bootout 操作。
  func launchctlDaemon(
    action: String,
    label: String,
    plistPath: String,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  )
  /// 将经严格路径与符号链接校验的 root 属主目标安全移入隔离回收目录。
  func trashRootOwnedPath(
    _ path: String,
    reply: @escaping @Sendable (PrivilegedHelperReply) -> Void
  )
}

/// 构造配置了严格白名单解码类集合的 NSXPCInterface 工厂。
public enum PrivilegedHelperXPCInterfaceFactory {
  /// 生成绑定 PrivilegedHelperXPCProtocol 且声明允许解码类的 XPC 接口描述。
  public static func makeInterface() -> NSXPCInterface {
    let interface = NSXPCInterface(with: PrivilegedHelperXPCProtocol.self)
    let allowedClasses = NSSet(objects: NSArray.self, NSString.self) as Set
    interface.setClasses(
      allowedClasses,
      for: #selector(PrivilegedHelperXPCProtocol.queryHealth(reply:)),
      argumentIndex: 2,
      ofReply: true
    )
    return interface
  }
}
