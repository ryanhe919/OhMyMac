// 基于 audit_token_t、SecCodeCopyGuestWithAttributes、Designated Requirement、Hardened Runtime 与 Team ID 的特权 XPC 鉴权器。

import Darwin
import Darwin.membership
import Foundation
import Security

/// 描述经 Security 框架解析后的 XPC 来电进程代码签名身份快照。
public struct PrivilegedCallerSigningIdentity: Sendable, Equatable {
  public let bundleIdentifier: String?
  public let teamIdentifier: String?
  public let signingFlags: UInt32
  public let isAdHocSigned: Bool
  public let hasHardenedRuntime: Bool
  public let isDynamicallyValid: Bool
  public let satisfiesDesignatedRequirement: Bool
  public let auditPID: pid_t

  /// 初始化 XPC 来电进程代码签名身份快照。
  public init(
    bundleIdentifier: String?,
    teamIdentifier: String?,
    signingFlags: UInt32,
    isAdHocSigned: Bool,
    hasHardenedRuntime: Bool? = nil,
    isDynamicallyValid: Bool = true,
    satisfiesDesignatedRequirement: Bool,
    auditPID: pid_t
  ) {
    self.bundleIdentifier = bundleIdentifier
    self.teamIdentifier = teamIdentifier
    self.signingFlags = signingFlags
    self.isAdHocSigned = isAdHocSigned
    self.hasHardenedRuntime =
      hasHardenedRuntime ?? ((signingFlags & SecCodeSignatureFlags.runtime.rawValue) != 0)
    self.isDynamicallyValid = isDynamicallyValid
    self.satisfiesDesignatedRequirement = satisfiesDesignatedRequirement
    self.auditPID = auditPID
  }
}

/// 标识特权 XPC 监听器拒绝来电连接的具体安全鉴权失败原因。
public enum PrivilegedAuditRejectionReason: String, Error, Sendable, Equatable {
  case missingAuditToken
  case invalidHelperTeamID
  case unsignedCaller
  case adHocSignedCaller
  case missingHardenedRuntime
  case invalidDynamicCodeStatus
  case bundleIdentifierMismatch
  case teamIdentifierMismatch
  case designatedRequirementFailed
  case callerNotAdministrator
  case securityFrameworkFailure
}

/// 描述当前进程通过 SecCodeCopySelf 读取的精简静态与动态签名信息快照。
public struct CurrentProcessCodeSigningInfo: Sendable, Equatable {
  public let bundleIdentifier: String?
  public let teamIdentifier: String?
  public let signingFlags: UInt32
  public let isAdHocSigned: Bool
  public let hasHardenedRuntime: Bool
  public let isDynamicallyValid: Bool

  /// 初始化当前进程代码签名基础信息快照。
  public init(
    bundleIdentifier: String?,
    teamIdentifier: String?,
    signingFlags: UInt32,
    isAdHocSigned: Bool,
    hasHardenedRuntime: Bool,
    isDynamicallyValid: Bool
  ) {
    self.bundleIdentifier = bundleIdentifier
    self.teamIdentifier = teamIdentifier
    self.signingFlags = signingFlags
    self.isAdHocSigned = isAdHocSigned
    self.hasHardenedRuntime = hasHardenedRuntime
    self.isDynamicallyValid = isDynamicallyValid
  }
}

/// 抽象基于 audit_token_t 的调用方代码签名核验接口以便安全对抗测试确定性注入。
public protocol PrivilegedClientCodeSigningVerifying: Sendable {
  /// 依据来电进程的 audit_token_t 与目标 Designated Requirement 字符串校验并返回签名身份。
  func inspectCaller(
    auditToken: audit_token_t,
    requirementString: String
  ) throws -> PrivilegedCallerSigningIdentity
}

/// 基于 macOS Security 框架执行真实 audit_token_t、CS_RUNTIME 与动态 CS_VALID 校验的生产实现。
public struct SecurityFrameworkCallerVerifier: PrivilegedClientCodeSigningVerifying, Sendable {
  private static let csValidFlag: UInt32 = 0x0000_0001  // macOS 内核代码签名动态 CS_VALID 有效标志位

  /// 初始化基于系统 Security 框架的来电签名校验器。
  public init() {}

  /// 使用 SecCodeCopyGuestWithAttributes、SecCodeCheckValidityWithErrors 与动态状态位校验来电进程。
  public func inspectCaller(
    auditToken: audit_token_t,
    requirementString: String
  ) throws -> PrivilegedCallerSigningIdentity {
    let tokenData = withUnsafeBytes(of: auditToken) { Data($0) }
    let attributes = [kSecGuestAttributeAudit as String: tokenData] as CFDictionary
    var guestCode: SecCode?
    let guestStatus = SecCodeCopyGuestWithAttributes(nil, attributes, [], &guestCode)
    guard guestStatus == errSecSuccess, let resolvedGuestCode = guestCode else {
      throw mapGuestLookupError(guestStatus)
    }

    var requirement: SecRequirement?
    let reqStatus = SecRequirementCreateWithString(
      requirementString as CFString,
      [],
      &requirement
    )
    guard reqStatus == errSecSuccess, let resolvedRequirement = requirement else {
      throw PrivilegedAuditRejectionReason.securityFrameworkFailure
    }

    var validityError: Unmanaged<CFError>?
    let validityStatus = SecCodeCheckValidityWithErrors(
      resolvedGuestCode,
      [],
      resolvedRequirement,
      &validityError
    )
    validityError?.release()

    var infoDict: CFDictionary?
    let infoFlags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
    let dynamicRef = unsafeBitCast(resolvedGuestCode, to: SecStaticCode.self)
    let infoStatus = SecCodeCopySigningInformation(dynamicRef, infoFlags, &infoDict)
    guard infoStatus == errSecSuccess, let dictionary = infoDict as? [String: Any] else {
      throw mapGuestLookupError(infoStatus)
    }

    let bundleID = dictionary[kSecCodeInfoIdentifier as String] as? String
    let teamID = dictionary[kSecCodeInfoTeamIdentifier as String] as? String
    let rawFlags = (dictionary[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
    let dynamicStatus = (dictionary[kSecCodeInfoStatus as String] as? NSNumber)?.uint32Value ?? 0
    let isAdHoc = (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
    let hasRuntime = (rawFlags & SecCodeSignatureFlags.runtime.rawValue) != 0
    let isValid = (dynamicStatus & Self.csValidFlag) != 0

    return PrivilegedCallerSigningIdentity(
      bundleIdentifier: bundleID,
      teamIdentifier: teamID,
      signingFlags: rawFlags,
      isAdHocSigned: isAdHoc,
      hasHardenedRuntime: hasRuntime,
      isDynamicallyValid: isValid,
      satisfiesDesignatedRequirement: validityStatus == errSecSuccess,
      auditPID: audit_token_to_pid(auditToken)
    )
  }

  /// 将 Security 框架错误码映射为无签名或通用框架校验失败枚举。
  private func mapGuestLookupError(_ status: OSStatus) -> PrivilegedAuditRejectionReason {
    if status == errSecCSUnsigned {
      return .unsignedCaller
    }
    return .securityFrameworkFailure
  }
}

/// 执行默认拒绝（fail-closed）的 XPC 来电进程 audit_token_t、签名要求、Hardened Runtime 与 Team ID 鉴权器。
public struct PrivilegedHelperAuditValidator: Sendable {
  private static let teamIDLength = 10  // Apple Developer Team ID 固定字符长度
  private static let adminGroupID: gid_t = 80  // macOS 系统管理员组 admin 的固定 GID
  private static let csValidFlag: UInt32 = 0x0000_0001  // macOS 内核动态代码签名 CS_VALID 有效位
  private static let bundleIDAllowedCharacters = CharacterSet(  // Bundle Identifier 白名单字符集
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-"
  )
  private static let teamIDAllowedCharacters = CharacterSet(  // Developer Team ID 允许的大写字母数字字符集
    charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
  )
  private static let forbiddenCallerEntitlements: [String] = [  // 禁止出现在特权 XPC 调用方中的调试与注入类高危权限
    "com.apple.security.get-task-allow",
    "com.apple.security.cs.disable-library-validation",
    "com.apple.security.cs.allow-dyld-environment-variables",
    "com.apple.security.cs.allow-unsigned-executable-memory",
  ]

  public let expectedBundleIdentifier: String
  public let expectedTeamIdentifier: String?
  private let verifier: any PrivilegedClientCodeSigningVerifying
  private let adminMembershipChecker: @Sendable (uid_t) -> Bool

  /// 使用预期客户端 Bundle ID、Team ID、签名校验器与可选管理员归属检查器初始化鉴权器。
  public init(
    expectedBundleIdentifier: String = PrivilegedHelperConstants.appBundleIdentifier,
    expectedTeamIdentifier: String?,
    verifier: any PrivilegedClientCodeSigningVerifying = SecurityFrameworkCallerVerifier(),
    adminMembershipChecker: @escaping @Sendable (uid_t) -> Bool = PrivilegedHelperAuditValidator
      .isAdministratorUID
  ) {
    self.expectedBundleIdentifier = expectedBundleIdentifier
    self.expectedTeamIdentifier = expectedTeamIdentifier
    self.verifier = verifier
    self.adminMembershipChecker = adminMembershipChecker
  }

  /// 使用线程安全 `<membership.h>` 核验指定 UID 是否为 root 或属于 macOS 管理员组（GID 80）。
  public static func isAdministratorUID(_ uid: uid_t) -> Bool {
    if uid == 0 {
      return true
    }
    var userUUID = uuid_t(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    var adminGroupUUID = uuid_t(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    let userOK = withUnsafeMutableBytes(of: &userUUID) { buf -> Int32 in
      guard let ptr = buf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return -1 }
      return mbr_uid_to_uuid(uid, ptr)
    }
    guard userOK == 0 else { return false }
    let groupOK = withUnsafeMutableBytes(of: &adminGroupUUID) { buf -> Int32 in
      guard let ptr = buf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return -1 }
      return mbr_gid_to_uuid(Self.adminGroupID, ptr)
    }
    guard groupOK == 0 else { return false }
    var isMember: Int32 = 0
    let checkOK = withUnsafePointer(to: userUUID) { uPtr in
      withUnsafePointer(to: adminGroupUUID) { gPtr in
        uPtr.withMemoryRebound(to: UInt8.self, capacity: 16) { uBytes in
          gPtr.withMemoryRebound(to: UInt8.self, capacity: 16) { gBytes in
            mbr_check_membership(uBytes, gBytes, &isMember)
          }
        }
      }
    }
    return checkOK == 0 && isMember != 0
  }

  /// 使用当前特权助手进程自身的代码签名 Team ID 构建默认拒绝的生产级鉴权器。
  public static func forCurrentProcess() -> PrivilegedHelperAuditValidator {
    PrivilegedHelperAuditValidator(
      expectedBundleIdentifier: PrivilegedHelperConstants.appBundleIdentifier,
      expectedTeamIdentifier: currentProcessTeamIdentifier()
    )
  }

  /// 严格校验 Team ID 是否为精确 10 位大写字母数字字符串。
  public static func isValidTeamIdentifier(_ teamID: String?) -> Bool {
    guard let teamID, teamID.count == Self.teamIDLength else {
      return false
    }
    return teamID.unicodeScalars.allSatisfy { Self.teamIDAllowedCharacters.contains($0) }
  }

  /// 严格校验客户端 Bundle Identifier 格式合法性以防止签名需求表达式注入。
  public static func isValidBundleIdentifier(_ bundleID: String) -> Bool {
    guard bundleID.count >= 3, bundleID.count <= 128, !bundleID.hasPrefix("."),
      !bundleID.hasSuffix("."), !bundleID.contains("..")
    else {
      return false
    }
    return bundleID.unicodeScalars.allSatisfy { Self.bundleIDAllowedCharacters.contains($0) }
  }

  /// 构造包含 Apple Developer ID 锚定与反注入权限排除的严格 Designated Requirement 表达式。
  public static func buildDesignatedRequirement(
    bundleIdentifier: String,
    teamIdentifier: String
  ) throws -> String {
    guard isValidBundleIdentifier(bundleIdentifier), isValidTeamIdentifier(teamIdentifier) else {
      throw PrivilegedAuditRejectionReason.invalidHelperTeamID
    }
    var clauses: [String] = [
      "identifier \"\(bundleIdentifier)\"",
      "anchor apple generic",
      "certificate leaf[subject.OU] = \"\(teamIdentifier)\"",
      "certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */",
      "certificate leaf[field.1.2.840.113635.100.6.13] /* exists */",
    ]
    for entitlement in Self.forbiddenCallerEntitlements {
      clauses.append("!(entitlement[\"\(entitlement)\"] /* exists */)")
    }
    return clauses.joined(separator: " and ")
  }

  /// 构造供客户端反向认证特权助手二进制身份的严格 Designated Requirement 表达式。
  public static func buildHelperDesignatedRequirement(teamIdentifier: String) throws -> String {
    try buildDesignatedRequirement(
      bundleIdentifier: PrivilegedHelperConstants.helperBundleIdentifier,
      teamIdentifier: teamIdentifier
    )
  }

  /// 通过 SecCodeCopySelf 提取当前运行进程的签名元数据、Hardened Runtime 与动态有效位。
  public static func copyCurrentProcessSigningInfo() -> (
    code: SecCode, info: CurrentProcessCodeSigningInfo
  )? {
    var selfCode: SecCode?
    guard SecCodeCopySelf([], &selfCode) == errSecSuccess, let resolvedSelf = selfCode else {
      return nil
    }
    var infoDict: CFDictionary?
    let flags = SecCSFlags(rawValue: kSecCSSigningInformation | kSecCSDynamicInformation)
    let dynamicRef = unsafeBitCast(resolvedSelf, to: SecStaticCode.self)
    guard SecCodeCopySigningInformation(dynamicRef, flags, &infoDict) == errSecSuccess,
      let dictionary = infoDict as? [String: Any]
    else {
      return nil
    }
    let bundleID = dictionary[kSecCodeInfoIdentifier as String] as? String
    let teamID = dictionary[kSecCodeInfoTeamIdentifier as String] as? String
    let rawFlags = (dictionary[kSecCodeInfoFlags as String] as? NSNumber)?.uint32Value ?? 0
    let dynamicStatus = (dictionary[kSecCodeInfoStatus as String] as? NSNumber)?.uint32Value ?? 0
    let snapshot = CurrentProcessCodeSigningInfo(
      bundleIdentifier: bundleID,
      teamIdentifier: isValidTeamIdentifier(teamID) ? teamID : nil,
      signingFlags: rawFlags,
      isAdHocSigned: (rawFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0,
      hasHardenedRuntime: (rawFlags & SecCodeSignatureFlags.runtime.rawValue) != 0,
      isDynamicallyValid: (dynamicStatus & Self.csValidFlag) != 0
    )
    return (resolvedSelf, snapshot)
  }

  /// 读取当前进程经非 Ad-hoc 且启用 Hardened Runtime 认证的 10 位 Team ID（无效时返回 nil）。
  public static func currentProcessTeamIdentifier() -> String? {
    guard let (_, snapshot) = copyCurrentProcessSigningInfo(),
      !snapshot.isAdHocSigned,
      snapshot.hasHardenedRuntime,
      snapshot.isDynamicallyValid
    else {
      return nil
    }
    return snapshot.teamIdentifier
  }

  /// 构造当前鉴权器绑定的客户端 Designated Requirement 供 NSXPCListener 逐消息内核校验。
  public func designatedRequirement() throws -> String {
    guard let expectedTeamID = expectedTeamIdentifier,
      Self.isValidTeamIdentifier(expectedTeamID)
    else {
      throw PrivilegedAuditRejectionReason.invalidHelperTeamID
    }
    return try Self.buildDesignatedRequirement(
      bundleIdentifier: expectedBundleIdentifier,
      teamIdentifier: expectedTeamID
    )
  }

  /// 校验来电进程的 audit_token_t、Hardened Runtime、动态有效位、Bundle ID、Team ID 与签名需求。
  public func verifyCaller(auditToken: audit_token_t) throws -> PrivilegedCallerSigningIdentity {
    let requirement = try designatedRequirement()
    guard let expectedTeamID = expectedTeamIdentifier else {
      throw PrivilegedAuditRejectionReason.invalidHelperTeamID
    }
    let identity = try verifier.inspectCaller(
      auditToken: auditToken,
      requirementString: requirement
    )
    let adHocBitSet = (identity.signingFlags & SecCodeSignatureFlags.adhoc.rawValue) != 0
    if identity.isAdHocSigned || adHocBitSet {
      throw PrivilegedAuditRejectionReason.adHocSignedCaller
    }
    let runtimeBitSet = (identity.signingFlags & SecCodeSignatureFlags.runtime.rawValue) != 0
    guard identity.hasHardenedRuntime && runtimeBitSet else {
      throw PrivilegedAuditRejectionReason.missingHardenedRuntime
    }
    guard identity.isDynamicallyValid else {
      throw PrivilegedAuditRejectionReason.invalidDynamicCodeStatus
    }
    guard let callerBundleID = identity.bundleIdentifier, !callerBundleID.isEmpty else {
      throw PrivilegedAuditRejectionReason.unsignedCaller
    }
    guard callerBundleID == expectedBundleIdentifier else {
      throw PrivilegedAuditRejectionReason.bundleIdentifierMismatch
    }
    guard let callerTeamID = identity.teamIdentifier, callerTeamID == expectedTeamID else {
      throw PrivilegedAuditRejectionReason.teamIdentifierMismatch
    }
    guard identity.satisfiesDesignatedRequirement else {
      throw PrivilegedAuditRejectionReason.designatedRequirementFailed
    }
    let callerUID = audit_token_to_euid(auditToken)
    guard adminMembershipChecker(callerUID) else {
      throw PrivilegedAuditRejectionReason.callerNotAdministrator
    }
    return identity
  }
}
