// 覆盖安全与隐私工作区类型枚举、格式化工具及 AI 复核纯元数据构造/计数/高亮聚合的单元测试。

import Foundation
import OhMyMacCore
import OhMyMacUI
import Testing

@testable import FeatureProtection

/// 覆盖 ProtectionTypes 全部枚举与着色工具及 ProtectionAIReviewSupport 全部分支的单元测试套件。
@MainActor
@Suite("Coverage: FeatureProtection Types, Formatting & AI Review Support")
struct ProtectionTypesAndAICoverageTests {
  /// 验证工作区模式、隐私筛选、权限分组、审计筛选、批量撤销模型与格式化工具全部枚举与边界。
  @Test("Protection workspace enums, batch revoke request, and formatting helpers cover all cases")
  func protectionTypesAndFormattingCoverAllVariants() {
    for mode in ProtectionWorkspaceMode.allCases {
      #expect(mode.id == mode.rawValue)
      #expect(!mode.displayName.isEmpty)
    }
    for filter in PrivacyFilterMode.allCases {
      #expect(filter.id == filter.rawValue)
      #expect(!filter.displayName.isEmpty)
      #expect(!filter.systemImage.isEmpty)
    }
    for grouping in PermissionsGroupingMode.allCases {
      #expect(grouping.id == grouping.rawValue)
      #expect(!grouping.displayName.isEmpty)
      #expect(!grouping.systemImage.isEmpty)
    }
    for auditFilter in PermissionsAuditFilter.allCases {
      #expect(auditFilter.id == auditFilter.rawValue)
      #expect(!auditFilter.displayName.isEmpty)
    }
    for risk in TccPermissionRiskLevel.allCases {
      _ = ProtectionFormatting.riskTint(risk)
    }
    for scope in TccPermissionScope.allCases {
      _ = ProtectionFormatting.scopeTint(scope)
    }
    #expect(ProtectionFormatting.formatBytes(0) == "0 B")
    #expect(!ProtectionFormatting.formatBytes(1_500_000).isEmpty)
    #expect(!ProtectionFormatting.formatBytes(UInt64.max).isEmpty)
    let utc = TimeZone(secondsFromGMT: 0) ?? .current
    #expect(ProtectionFormatting.formatTimestamp(0, timeZone: utc) == "—")
    #expect(
      ProtectionFormatting.formatTimestamp(1_700_000_000, timeZone: utc) == "2023-11-14 22:13")

    let dupA = TccAuditEntry(
      clientBundleID: "com.demo.app", clientDisplayName: "Demo",
      service: "kTCCServiceCamera", tccutilServiceName: "Camera",
      serviceDisplayName: "Camera", symbolName: "camera", allowed: true,
      scope: .user, riskLevel: .high, settingsURL: nil, isInstalled: true,
      codeSignStatus: .signedValid, isAppleSystemApp: false, canRevokeViaTccutil: true
    )
    let dupB = TccAuditEntry(
      clientBundleID: "com.demo.app", clientDisplayName: "Demo",
      service: "kTCCServiceCamera", tccutilServiceName: "Camera",
      serviceDisplayName: "Camera", symbolName: "camera", allowed: true,
      scope: .system, riskLevel: .high, settingsURL: nil, isInstalled: true,
      codeSignStatus: .signedValid, isAppleSystemApp: false, canRevokeViaTccutil: true
    )
    let app = TccAppPermissionSummary(
      clientBundleID: "com.demo.app", displayName: "Demo",
      entries: [dupA, dupB], allowedCount: 2, criticalCount: 0,
      isInstalled: true, codeSignStatus: .signedValid, isAppleSystemApp: false,
      isLeftoverOrphan: false, isUnsignedOrBrokenSignature: false, hasHighRiskCombo: false
    )
    let batchReq = PermissionBatchRevokeRequest(
      app: app, revokableEntries: [dupA, dupB], settingsOnlyEntries: []
    )
    #expect(batchReq.id == app.id)
    #expect(batchReq.revokableEntries.count == 1)
    #expect(batchReq.commandPreviews == ["/usr/bin/tccutil reset Camera com.demo.app"])
  }

  /// 验证安全 AI 复核支持的结论色调、路径摘要脱敏、权限优先截断与全部风险标签生成规则。
  @Test("ProtectionAIReviewSupport tones, path digesting, prioritization, and risk labels")
  func protectionAIReviewMappingAndRiskLabels() {
    #expect(ProtectionAIReviewSupport.verdictTone(for: .safeToProceed) == .safe)
    #expect(ProtectionAIReviewSupport.verdictTone(for: .reviewCarefully) == .caution)
    #expect(ProtectionAIReviewSupport.verdictTone(for: .recommendKeep) == .keep)
    #expect(ProtectionAIReviewSupport.verdictTone(for: .suspicious) == .suspicious)
    #expect(ProtectionAIReviewSupport.verdictTone(for: .uncertain) == .uncertain)

    let verdict = AIReviewVerdict(
      itemID: "x", verdict: .suspicious, confidence: 0.9, summary: "s",
      rationale: "r", suggestedAction: "a", provider: .openAIAPI,
      modelID: "gpt-4o", reviewedAtEpochSecs: 1_775_000_000
    )
    #expect(ProtectionAIReviewSupport.providerCaption(for: verdict).contains("gpt-4o"))

    let pathID = ProtectionAIReviewSupport.permissionAppItemID(
      forClientBundleID: "/Users/secretuser/bin/custom-cli"
    )
    #expect(pathID.hasPrefix("tcc-path:"))
    #expect(!pathID.contains("secretuser"))
    #expect(
      ProtectionAIReviewSupport.permissionAppItemID(forClientBundleID: "Com.Vendor.App")
        == "com.vendor.app"
    )

    let protectedThreat = MalwareThreat(
      id: "t-prot", ruleID: "R1", ruleName: "Prot", family: "Sys",
      severity: .medium, layer: .yaraRule, filePath: "/System/Library/a",
      sha256Hex: String(repeating: "a", count: 64), description: "d",
      canQuarantine: false, protectionReason: "SIP"
    )
    let protectedInput = ProtectionAIReviewSupport.makeThreatInput(protectedThreat)
    #expect(protectedInput.metadata["protectionReason"] == "SIP")
    #expect(protectedInput.riskOrConfidenceLabel == "medium protected system review")

    let lowThreat = MalwareThreat(
      id: "t-low", ruleID: "R2", ruleName: "Heur", family: "Test",
      severity: .low, layer: .heuristicScript, filePath: "/tmp/s.sh",
      sha256Hex: String(repeating: "b", count: 64), description: "d",
      canQuarantine: true
    )
    #expect(
      ProtectionAIReviewSupport.makeThreatInput(lowThreat).riskOrConfidenceLabel
        == "low caution heuristic_script review"
    )

    let lowQuar = QuarantineEntry(
      id: "q-low", originalPath: "/tmp/a.sh", fileName: "a.sh",
      sha256Hex: String(repeating: "c", count: 64), fileSizeBytes: 64,
      originalMode: 0o644, ruleID: "R3", ruleName: "Heur", family: "Test",
      severity: .medium, reason: "test", quarantinedAtEpochSecs: 1_775_000_000
    )
    #expect(
      ProtectionAIReviewSupport.makeQuarantineInput(lowQuar).riskOrConfidenceLabel
        == "medium caution review"
    )

    let findingWithProfile = PrivacyFinding(
      id: "chrome-p1", category: .browserCookies, browser: .chrome,
      profileName: "Work Profile", title: "Cookies", subtitle: "sub"
    )
    let findingInput = ProtectionAIReviewSupport.makePrivacyFindingInput(findingWithProfile)
    #expect(findingInput.metadata["profileName"] == "Work Profile")
    #expect(findingInput.riskOrConfidenceLabel == "caution cookie review")
  }

  /// 验证权限应用的五类风险标签分类与按高危/残留优先截断逻辑（含无标记回退与 35 上限）。
  @Test("Permission app risk labels and prioritizedPermissionApps flagged vs unflagged fallback")
  func permissionRiskLabelsAndPrioritization() {
    let appleApp = TccAppPermissionSummary(
      clientBundleID: "com.apple.Finder", displayName: "Finder", entries: [],
      allowedCount: 1, criticalCount: 1, isInstalled: true, codeSignStatus: .signedValid,
      isAppleSystemApp: true, isLeftoverOrphan: false, isUnsignedOrBrokenSignature: false,
      hasHighRiskCombo: false
    )
    let orphanApp = TccAppPermissionSummary(
      clientBundleID: "com.removed.tool", displayName: "Removed", entries: [],
      allowedCount: 1, criticalCount: 0, isInstalled: false, codeSignStatus: .signedValid,
      isAppleSystemApp: false, isLeftoverOrphan: true, isUnsignedOrBrokenSignature: false,
      hasHighRiskCombo: false
    )
    let criticalApp = TccAppPermissionSummary(
      clientBundleID: "com.vendor.screen", displayName: "Recorder", entries: [],
      allowedCount: 1, criticalCount: 1, isInstalled: true, codeSignStatus: .signedValid,
      isAppleSystemApp: false, isLeftoverOrphan: false, isUnsignedOrBrokenSignature: false,
      hasHighRiskCombo: false
    )
    let standardApp = TccAppPermissionSummary(
      clientBundleID: "com.vendor.notes", displayName: "Notes", entries: [],
      allowedCount: 1, criticalCount: 0, isInstalled: true, codeSignStatus: .signedValid,
      isAppleSystemApp: false, isLeftoverOrphan: false, isUnsignedOrBrokenSignature: false,
      hasHighRiskCombo: false
    )

    #expect(
      ProtectionAIReviewSupport.makePermissionAppInput(appleApp).riskOrConfidenceLabel
        == "apple system protected"
    )
    #expect(
      ProtectionAIReviewSupport.makePermissionAppInput(orphanApp).riskOrConfidenceLabel
        == "leftover orphan permission"
    )
    #expect(
      ProtectionAIReviewSupport.makePermissionAppInput(criticalApp).riskOrConfidenceLabel
        == "caution permission review"
    )
    #expect(
      ProtectionAIReviewSupport.makePermissionAppInput(standardApp).riskOrConfidenceLabel
        == "standard permission review"
    )

    let flaggedOnly = ProtectionAIReviewSupport.prioritizedPermissionApps(
      from: [appleApp, standardApp, orphanApp, criticalApp]
    )
    #expect(flaggedOnly.map(\.clientBundleID) == ["com.removed.tool"])

    let manyStandard = (0..<40).map { idx in
      TccAppPermissionSummary(
        clientBundleID: "com.std.app.\(idx)", displayName: "Std \(idx)", entries: [],
        allowedCount: 1, criticalCount: 0, isInstalled: true, codeSignStatus: .signedValid,
        isAppleSystemApp: false, isLeftoverOrphan: false, isUnsignedOrBrokenSignature: false,
        hasHighRiskCombo: false
      )
    }
    let fallbackBatch = ProtectionAIReviewSupport.prioritizedPermissionApps(from: manyStandard)
    #expect(fallbackBatch.count == ProtectionAIReviewSupport.maxBatchItems)
  }

  /// 验证安全 AI 复核五档计数、分组头最高风险结论优先级排序以及 triggerReview 全部调用分支。
  @Test("ProtectionAIReviewSupport batchCounts, groupHighlightVerdict priority, and triggerReview")
  func protectionAIReviewBatchCountsHighlightAndTrigger() async throws {
    let credStore = InMemoryAICredentialStore(apiKeys: [
      .openAIAPI: AIAPIKeyCredential(apiKey: "sk-prot-5", updatedAtEpochSecs: 1_775_000_000)
    ])
    let coordinator = AIReviewCoordinator(
      configStore: InMemoryAIProviderConfigStore(),
      credentialStore: credStore,
      codexOAuthClient: OpenAICodexOAuthClient(credentialStore: credStore),
      service: AllVerdictsProtectionAIService(verdicts: [
        "f-safe": .safeToProceed,
        "f-uncertain": .uncertain,
        "f-caution": .reviewCarefully,
        "f-keep": .recommendKeep,
        "f-suspicious": .suspicious,
      ]),
      mutationBus: WorkspaceMutationBus()
    )

    let findings = ["f-safe", "f-uncertain", "f-caution", "f-keep", "f-suspicious"].map { id in
      PrivacyFinding(id: id, category: .browserCache, browser: .chrome, title: id, subtitle: "sub")
    }
    #expect(
      ProtectionAIReviewSupport.groupHighlightVerdict(for: findings, coordinator: coordinator)
        == nil
    )

    ProtectionAIReviewSupport.triggerReview(
      coordinator: coordinator, configActions: nil, domain: .protectionPrivacy, items: []
    )
    ProtectionAIReviewSupport.triggerReview(
      coordinator: coordinator,
      configActions: nil,
      domain: .protectionPrivacy,
      items: findings.map(ProtectionAIReviewSupport.makePrivacyFindingInput(_:))
    )
    for _ in 0..<80
    where coordinator.verdict(for: "f-suspicious", in: .protectionPrivacy) == nil {
      try await Task.sleep(for: .milliseconds(10))
    }

    let counts = ProtectionAIReviewSupport.batchCounts(
      for: findings.map(\.id) + ["missing"],
      in: .protectionPrivacy,
      coordinator: coordinator
    )
    #expect(
      counts == ProtectionAIReviewCounts(safe: 1, caution: 1, keep: 1, suspicious: 1, uncertain: 1)
    )
    #expect(counts.total == 5)

    #expect(
      ProtectionAIReviewSupport.groupHighlightVerdict(for: findings, coordinator: coordinator)?
        .verdict == .suspicious
    )
    #expect(
      ProtectionAIReviewSupport.groupHighlightVerdict(
        for: Array(findings.prefix(4)), coordinator: coordinator
      )?.verdict == .recommendKeep
    )
    #expect(
      ProtectionAIReviewSupport.groupHighlightVerdict(
        for: Array(findings.prefix(3)), coordinator: coordinator
      )?.verdict == .reviewCarefully
    )
    #expect(
      ProtectionAIReviewSupport.groupHighlightVerdict(
        for: Array(findings.prefix(2)), coordinator: coordinator
      )?.verdict == .uncertain
    )
    #expect(
      ProtectionAIReviewSupport.groupHighlightVerdict(
        for: Array(findings.prefix(1)), coordinator: coordinator
      )?.verdict == .safeToProceed
    )

    let unconfigured = AIReviewCoordinator.makeMock(
      configured: false, mutationBus: WorkspaceMutationBus()
    )
    ProtectionAIReviewSupport.triggerReview(
      coordinator: unconfigured,
      configActions: nil,
      domain: .protectionMalware,
      items: [ProtectionAIReviewSupport.makePrivacyFindingInput(findings[0])]
    )
    for _ in 0..<80 where unconfigured.domainError(for: .protectionMalware) == nil {
      try await Task.sleep(for: .milliseconds(10))
    }
    #expect(unconfigured.domainError(for: .protectionMalware) != nil)
  }
}
