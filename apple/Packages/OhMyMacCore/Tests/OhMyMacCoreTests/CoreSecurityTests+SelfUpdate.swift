// 验证应用自更新安装器的防降级、包标识校验、代码签名拦截、摘要强约束及目标路径安全护栏。

import Foundation
import Testing

@testable import OhMyMacCore

/// 描述单组应当被自更新安装器拦截的恶意或未达标 DMG 测试参数。
private struct RejectedDMGSpec {
  let bundleID: String
  let bundledVersion: String
  let releaseVersion: String
  let signAdHoc: Bool
  let sha256Verified: Bool
}

extension CoreSecurityTests {
  /// 验证自更新安装器拒绝包标识不匹配、降级版本、版本伪造、签名受损及缺少摘要校验的 Ad-hoc 包。
  @Test(
    "MacOSAppUpdateInstaller blocks bundle ID spoofing, downgrade, broken signature, and unverified Ad-hoc"
  )
  func selfUpdateInstallerBlocksTamperedAndDowngradedBundles() async throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-selfupdate-\(UUID().uuidString)", isDirectory: true)
    let updatesDir = sandbox.appendingPathComponent("Updates", isDirectory: true)
    try FileManager.default.createDirectory(at: updatesDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let currentApp = sandbox.appendingPathComponent("Current.app", isDirectory: true)
    try AppUpdateTests.createSignedTestApp(
      at: currentApp,
      bundleID: "dev.ohmymac.app",
      version: "2.0.0",
      marker: "current"
    )
    let installer = MacOSAppUpdateInstaller()

    let rejectedSpecs = [
      RejectedDMGSpec(
        bundleID: "com.evil.spoof",
        bundledVersion: "2.1.0",
        releaseVersion: "2.1.0",
        signAdHoc: true,
        sha256Verified: true
      ),
      RejectedDMGSpec(
        bundleID: "dev.ohmymac.app",
        bundledVersion: "1.9.0",
        releaseVersion: "1.9.0",
        signAdHoc: true,
        sha256Verified: true
      ),
      RejectedDMGSpec(
        bundleID: "dev.ohmymac.app",
        bundledVersion: "2.2.0",
        releaseVersion: "2.1.0",
        signAdHoc: true,
        sha256Verified: true
      ),
      RejectedDMGSpec(
        bundleID: "dev.ohmymac.app",
        bundledVersion: "2.1.0",
        releaseVersion: "2.1.0",
        signAdHoc: false,
        sha256Verified: true
      ),
      RejectedDMGSpec(
        bundleID: "dev.ohmymac.app",
        bundledVersion: "2.1.0",
        releaseVersion: "2.1.0",
        signAdHoc: true,
        sha256Verified: false
      ),
    ]

    for spec in rejectedSpecs {
      try await expectRejectedDMG(
        spec,
        sandbox: sandbox,
        updatesDir: updatesDir,
        currentApp: currentApp,
        installer: installer
      )
    }
  }

  /// 验证目标路径安全护栏拒绝符号链接、系统受保护目录、非应用包、无写权限目录及越界暂存路径。
  @Test("MacOSAppUpdateInstaller rejects symlink, system, non-writable target, and staging escape")
  func selfUpdateInstallerTargetAndStagingGuards() throws {
    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-target-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let installer = MacOSAppUpdateInstaller()

    #expect(
      installer.validateTargetEligibility(targetAppURL: URL(fileURLWithPath: "/tmp/not-app")) != nil
    )
    #expect(
      installer.validateTargetEligibility(
        targetAppURL: URL(fileURLWithPath: "/System/Applications/Safari.app")
      ) != nil
    )

    let realApp = sandbox.appendingPathComponent("Real.app", isDirectory: true)
    try AppUpdateTests.createSignedTestApp(
      at: realApp,
      bundleID: "dev.ohmymac.app",
      version: "1.0.0",
      marker: "real"
    )
    let symlinkApp = sandbox.appendingPathComponent("Link.app", isDirectory: true)
    try FileManager.default.createSymbolicLink(at: symlinkApp, withDestinationURL: realApp)
    #expect(installer.validateTargetEligibility(targetAppURL: symlinkApp) != nil)

    let readOnlyDir = sandbox.appendingPathComponent("LockedDir", isDirectory: true)
    try FileManager.default.createDirectory(at: readOnlyDir, withIntermediateDirectories: true)
    let lockedApp = readOnlyDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try AppUpdateTests.createSignedTestApp(
      at: lockedApp,
      bundleID: "dev.ohmymac.app",
      version: "1.0.0",
      marker: "locked"
    )
    try FileManager.default.setAttributes(
      [.posixPermissions: 0o555], ofItemAtPath: readOnlyDir.path)
    defer {
      try? FileManager.default.setAttributes(
        [.posixPermissions: 0o755],
        ofItemAtPath: readOnlyDir.path
      )
    }
    #expect(installer.validateTargetEligibility(targetAppURL: lockedApp) != nil)

    let release = try AppUpdateTests.makeSyntheticRelease(version: "2.0.0")
    let escapedPrepared = PreparedAppUpdate(
      localDMGURL: sandbox.appendingPathComponent("fake.dmg"),
      stagedAppURL: realApp,
      stagingDirectoryURL: sandbox.appendingPathComponent("other-staging", isDirectory: true),
      targetAppURL: realApp,
      sha256Verified: true,
      canAutoInstall: true
    )
    #expect(throws: AppUpdateError.self) {
      try installer.launchDetachedInstall(
        AppUpdateInstallRequest(
          release: release,
          prepared: escapedPrepared,
          currentPID: 12345,
          errorLogURL: sandbox.appendingPathComponent("err.log"),
          scriptDirectoryURL: sandbox,
          relaunchAfterInstall: false
        )
      )
    }
  }

  /// 构造单组恶意或未达标 DMG 并断言安装器拒绝准备同时清理被污染 DMG 文件。
  private func expectRejectedDMG(
    _ spec: RejectedDMGSpec,
    sandbox: URL,
    updatesDir: URL,
    currentApp: URL,
    installer: MacOSAppUpdateInstaller
  ) async throws {
    let caseDir = sandbox.appendingPathComponent("case-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: caseDir, withIntermediateDirectories: true)
    let appInDmg = caseDir.appendingPathComponent("OhMyMac.app", isDirectory: true)
    try AppUpdateTests.createSignedTestApp(
      at: appInDmg,
      bundleID: spec.bundleID,
      version: spec.bundledVersion,
      marker: "bad",
      signAdHoc: spec.signAdHoc
    )
    let dmgURL = updatesDir.appendingPathComponent("bad-\(UUID().uuidString).dmg")
    try AppUpdateTests.createRealDMG(from: caseDir, to: dmgURL, volumeName: "BadUpdate")

    let release = try AppUpdateTests.makeSyntheticRelease(version: spec.releaseVersion)
    await #expect(throws: AppUpdateError.self) {
      _ = try await installer.prepareUpdate(
        AppUpdatePrepareRequest(
          release: release,
          localDMGURL: dmgURL,
          sha256Verified: spec.sha256Verified,
          currentVersion: SemanticVersion(major: 2, minor: 0, patch: 0),
          expectedBundleID: "dev.ohmymac.app",
          targetAppURL: currentApp,
          stagingRootURL: updatesDir
        )
      )
    }
    #expect(!FileManager.default.fileExists(atPath: dmgURL.path))
  }

  /// 验证更新网络 SSRF 守卫、多行 SHA-256 故障关闭、Release 页域名白名单及应用包逃逸符号链接拦截。
  @Test(
    "UpdaterNetworkGuard, multi-line SHA-256 parser, release page URL guard, and symlink escape check"
  )
  func updaterNetworkGuardChecksumReleaseURLAndSymlinkContainment() throws {
    let blockedURLs = [
      "http://github.com/ryanhe919/OhMyMac",
      "https://127.0.0.1/appcast.xml",
      "https://169.254.169.254/latest/meta-data",
      "https://[::1]/appcast.xml",
      "https://[2002:7f00:1::1]/appcast.xml",
      "https://user:pass@github.com/ryanhe919/OhMyMac",
      "https://localhost.localdomain/appcast.xml",
    ]
    for raw in blockedURLs {
      let url = try #require(URL(string: raw))
      #expect(throws: (any Error).self, "Expected updater URL blocked: \(raw)") {
        try UpdaterNetworkGuard.validateURL(url)
      }
    }
    try UpdaterNetworkGuard.validateURL(
      try #require(URL(string: "https://github.com/ryanhe919/OhMyMac/releases")),
      allowedDomainSuffixes: UpdaterNetworkGuard.githubAllowedDomainSuffixes
    )

    let hashA = String(repeating: "a", count: 64)
    let hashB = String(repeating: "b", count: 64)
    let multiLine = "\(hashA)  OhMyMac-1.0.dmg\n\(hashB)  OhMyMac-2.0.dmg\n"
    #expect(
      GitHubReleaseClient.parseSHA256Checksum(from: multiLine, filename: "OhMyMac-2.0.dmg")
        == hashB
    )
    #expect(
      GitHubReleaseClient.parseSHA256Checksum(from: multiLine, filename: "OhMyMac-3.0.dmg")
        == nil
    )
    #expect(
      GitHubReleaseClient.parseSHA256Checksum(from: "\(hashA)\n", filename: "AnyFile.dmg")
        == hashA
    )

    let repo = "ryanhe919/OhMyMac"
    let validRelease = URL(string: "https://github.com/ryanhe919/OhMyMac/releases/tag/v1.2.3")
    #expect(
      AppUpdateManager.validatedReleasePageURL(candidate: validRelease, repository: repo)
        == validRelease
    )
    for evilRaw in [
      "file:///System/Applications/Calculator.app",
      "http://github.com/ryanhe919/OhMyMac",
      "https://evil.example.com/phish",
      "https://user:pass@github.com/ryanhe919/OhMyMac",
    ] {
      let evilURL = URL(string: evilRaw)
      let resolved = AppUpdateManager.validatedReleasePageURL(candidate: evilURL, repository: repo)
      #expect(resolved?.absoluteString == "https://github.com/ryanhe919/OhMyMac/releases")
    }

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-sym-\(UUID().uuidString)", isDirectory: true)
    let appRoot = sandbox.appendingPathComponent("Bundle.app", isDirectory: true)
    let versionsDir = appRoot.appendingPathComponent(
      "Contents/Frameworks/Foo.framework/Versions/A",
      isDirectory: true
    )
    try FileManager.default.createDirectory(at: versionsDir, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let internalLink = appRoot.appendingPathComponent(
      "Contents/Frameworks/Foo.framework/Versions/Current"
    )
    try FileManager.default.createSymbolicLink(
      atPath: internalLink.path,
      withDestinationPath: "A"
    )
    try MacOSAppUpdateInstaller.validateNoEscapingSymlinks(inside: appRoot)

    let escapingLink = appRoot.appendingPathComponent("Contents/Resources/escape")
    try FileManager.default.createDirectory(
      at: escapingLink.deletingLastPathComponent(),
      withIntermediateDirectories: true
    )
    try FileManager.default.createSymbolicLink(
      atPath: escapingLink.path,
      withDestinationPath: "../../../../../../etc/hosts"
    )
    #expect(throws: AppUpdateError.self) {
      try MacOSAppUpdateInstaller.validateNoEscapingSymlinks(inside: appRoot)
    }
  }

  /// 验证自更新代码签名策略对 Developer ID、Apple Development、Ad-hoc 与畸形 Team ID 的分级约束及内联 `-R =...` 校验。
  @Test(
    "MacOSAppUpdateInstaller enforces Developer ID vs Apple Development signature requirements and inline codesign -R"
  )
  func selfUpdateCodeSigningPolicyAndInlineRequirementVerification() throws {
    let devIDSummary = MacOSAppUpdateInstaller.SignatureSummary(
      isSigned: true,
      hasAppleGenericAnchor: true,
      hasDeveloperIDAnchor: true,
      teamID: "K6GAQ4B4FH"
    )
    let devIDReq = try #require(
      MacOSAppUpdateInstaller.buildUpdateVerificationRequirement(for: devIDSummary)
    )
    #expect(devIDReq.contains("certificate leaf[subject.OU] = \"K6GAQ4B4FH\""))
    #expect(devIDReq.contains("1.2.840.113635.100.6.2.6"))

    let appleDevSummary = MacOSAppUpdateInstaller.SignatureSummary(
      isSigned: true,
      hasAppleGenericAnchor: true,
      hasDeveloperIDAnchor: false,
      teamID: "K6GAQ4B4FH"
    )
    let appleDevReq = try #require(
      MacOSAppUpdateInstaller.buildUpdateVerificationRequirement(for: appleDevSummary)
    )
    #expect(appleDevReq == "anchor apple generic and certificate leaf[subject.OU] = \"K6GAQ4B4FH\"")

    let adHocSummary = MacOSAppUpdateInstaller.SignatureSummary(
      isSigned: true,
      hasAppleGenericAnchor: false,
      hasDeveloperIDAnchor: false,
      teamID: nil
    )
    #expect(MacOSAppUpdateInstaller.buildUpdateVerificationRequirement(for: adHocSummary) == nil)

    let injectedTeamSummary = MacOSAppUpdateInstaller.SignatureSummary(
      isSigned: true,
      hasAppleGenericAnchor: true,
      hasDeveloperIDAnchor: false,
      teamID: "K6GA\" or true"
    )
    #expect(
      MacOSAppUpdateInstaller.buildUpdateVerificationRequirement(for: injectedTeamSummary) == nil
    )

    let sandbox = URL(fileURLWithPath: "/private/tmp", isDirectory: true)
      .appendingPathComponent("omm-sec-req-\(UUID().uuidString)", isDirectory: true)
    try FileManager.default.createDirectory(at: sandbox, withIntermediateDirectories: true)
    defer { try? FileManager.default.removeItem(at: sandbox) }

    let adHocApp = sandbox.appendingPathComponent("AdHoc.app", isDirectory: true)
    try AppUpdateTests.createSignedTestApp(
      at: adHocApp,
      bundleID: "dev.ohmymac.app",
      version: "1.0.0",
      marker: "adhoc"
    )
    let inspected = MacOSAppUpdateInstaller.inspectCodeSignature(at: adHocApp)
    #expect(inspected.isSigned)
    #expect(!inspected.hasAppleGenericAnchor)
    #expect(!inspected.hasDeveloperIDAnchor)
    #expect(inspected.teamID == nil)

    do {
      try MacOSAppUpdateInstaller.verifyCodesignTarget(
        adHocApp,
        requirement: "anchor apple generic"
      )
      Issue.record("Expected Ad-hoc app to fail anchor apple generic requirement")
    } catch let error as AppUpdateError {
      if case .installIntegrityFailed(let detail) = error {
        #expect(!detail.contains("No such file or directory"))
        #expect(detail.localizedCaseInsensitiveContains("failed to satisfy"))
      } else {
        Issue.record("Unexpected AppUpdateError variant: \(error)")
      }
    }
  }
}
