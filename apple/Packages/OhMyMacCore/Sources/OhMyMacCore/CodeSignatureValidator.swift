// 提供全仓统一的应用代码签名探测、Developer ID 信任链锚定判定与内联 codesign -R 约束校验能力。

import Foundation

/// 记录应用包或可执行文件的代码签名存在状态、Apple 信任链锚定、Developer ID 锚定与开发者团队标识。
public struct CodeSignatureSummary: Sendable, Equatable {
  public let isSigned: Bool
  public let hasAppleGenericAnchor: Bool
  public let hasDeveloperIDAnchor: Bool
  public let teamID: String?

  /// 初始化代码签名摘要模型。
  public init(
    isSigned: Bool,
    hasAppleGenericAnchor: Bool,
    hasDeveloperIDAnchor: Bool,
    teamID: String?
  ) {
    self.isSigned = isSigned
    self.hasAppleGenericAnchor = hasAppleGenericAnchor
    self.hasDeveloperIDAnchor = hasDeveloperIDAnchor
    self.teamID = teamID
  }
}

/// 统一承载自更新安装器与 Sparkle 直连更新器共用的 codesign 内联约束核验与 Developer ID 锚定逻辑。
public enum CodeSignatureValidator {
  /// 封装受控 codesign 子进程执行的退出码、标准输出与标准错误文本。
  public struct CommandOutput: Sendable, Equatable {
    public let exitCode: Int32
    public let stdout: String
    public let stderr: String

    /// 初始化受控命令执行输出快照。
    public init(exitCode: Int32, stdout: String, stderr: String) {
      self.exitCode = exitCode
      self.stdout = stdout
      self.stderr = stderr
    }
  }

  /// 供测试注入的可替代代码签名命令执行闭包类型。
  public typealias CommandRunner =
    @Sendable (_ executable: String, _ arguments: [String]) ->
    CommandOutput

  public static let codesignExecutablePath = "/usr/bin/codesign"  // 系统 codesign 路径
  public static let appleGenericAnchorRequirement = "anchor apple generic"  // Apple 根锚点约束
  public static let developerIDAnchorOID = "1.2.840.113635.100.6.2.6"  // Developer ID 证书链 OID
  public static let developerIDAnchorRequirement =  // Apple Developer ID 中间证书链约束表达式
    "anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] /* exists */"

  /// 确保传递给 `codesign -R` 的内联需求表达式始终携带 `=` 前缀以防被当作文件路径解析。
  public static func inlineRequirementArgument(for requirement: String) -> String {
    let trimmed = requirement.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.hasPrefix("=") ? trimmed : "=\(trimmed)"
  }

  /// 依据当前已安装应用的签名摘要构造新版应用必须满足的严格内联代码签名约束表达式。
  public static func buildUpdateVerificationRequirement(
    for currentSignature: CodeSignatureSummary
  ) -> String? {
    guard currentSignature.hasAppleGenericAnchor,
      let expectedTeam = currentSignature.teamID,
      PrivilegedHelperAuditValidator.isValidTeamIdentifier(expectedTeam)
    else {
      return nil
    }
    if currentSignature.hasDeveloperIDAnchor {
      return
        "anchor apple generic and certificate leaf[subject.OU] = \"\(expectedTeam)\" and certificate 1[field.\(developerIDAnchorOID)] /* exists */"
    }
    return "anchor apple generic and certificate leaf[subject.OU] = \"\(expectedTeam)\""
  }

  /// 对目标应用包或二进制执行严格代码签名校验，提供需求表达式时强制使用 `-R "=<requirement>"` 内联模式。
  public static func verifyTarget(
    at targetURL: URL,
    requirement: String? = nil,
    runner: CommandRunner? = nil
  ) -> CommandOutput {
    let execute = runner ?? defaultCommandRunner
    let arguments: [String]
    if let requirement, !requirement.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      arguments = [
        "--verify", "--strict", "-R", inlineRequirementArgument(for: requirement), targetURL.path,
      ]
    } else {
      arguments = ["--verify", "--strict", targetURL.path]
    }
    return execute(codesignExecutablePath, arguments)
  }

  /// 检查应用包是否具备有效代码签名、Apple 信任链锚定、Developer ID OID 锚定及开发者 Team ID。
  public static func inspectCodeSignature(
    at targetURL: URL,
    runner: CommandRunner? = nil
  ) -> CodeSignatureSummary {
    if runner == nil && !FileManager.default.fileExists(atPath: targetURL.path) {
      return CodeSignatureSummary(
        isSigned: false,
        hasAppleGenericAnchor: false,
        hasDeveloperIDAnchor: false,
        teamID: nil
      )
    }
    let execute = runner ?? defaultCommandRunner
    let infoResult = execute(codesignExecutablePath, ["-dvv", targetURL.path])
    guard infoResult.exitCode == 0 else {
      return CodeSignatureSummary(
        isSigned: false,
        hasAppleGenericAnchor: false,
        hasDeveloperIDAnchor: false,
        teamID: nil
      )
    }
    let hasAnchor =
      verifyTarget(at: targetURL, requirement: appleGenericAnchorRequirement, runner: execute)
      .exitCode == 0
    let hasDevID =
      hasAnchor
      ? verifyTarget(at: targetURL, requirement: developerIDAnchorRequirement, runner: execute)
        .exitCode == 0
      : false
    let teamID = extractTeamIdentifier(from: infoResult.stderr + "\n" + infoResult.stdout)
    return CodeSignatureSummary(
      isSigned: true,
      hasAppleGenericAnchor: hasAnchor,
      hasDeveloperIDAnchor: hasDevID,
      teamID: teamID
    )
  }

  /// 从 `codesign -dvv` 合并输出文本中提取非空的开发者 TeamIdentifier 值。
  private static func extractTeamIdentifier(from output: String) -> String? {
    for line in output.split(whereSeparator: \.isNewline) {
      let trimmed = line.trimmingCharacters(in: .whitespaces)
      guard trimmed.hasPrefix("TeamIdentifier=") else { continue }
      let value = String(trimmed.dropFirst("TeamIdentifier=".count))
        .trimmingCharacters(in: .whitespaces)
      if !value.isEmpty && value.lowercased() != "not set" {
        return value
      }
      break
    }
    return nil
  }

  /// 默认使用带超时与固定英文区域受控环境的子进程执行器运行 codesign 工具。
  private static func defaultCommandRunner(
    _ executable: String,
    _ arguments: [String]
  ) -> CommandOutput {
    let result = SparkleUpdaterService.runBoundedProcess(executable, arguments: arguments)
    return CommandOutput(exitCode: result.exitCode, stdout: result.stdout, stderr: result.stderr)
  }
}
