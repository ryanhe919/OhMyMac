// 将 Rust 核心生成的后台健康告警标题、详情及只读定时计划任务摘要映射为原生双语本地化展示文案。

import Foundation

extension HealthAlertEvent {
  /// 返回适配当前应用语言的健康告警本地化标题。
  public var localizedTitle: String {
    switch kind {
    case .lowDiskSpace:
      return L10n.tr("daemon.alert.title.lowDiskSpace")
    case .trashOverflow:
      return L10n.tr("daemon.alert.title.trashOverflow")
    case .sustainedMemoryPressure:
      return L10n.tr("daemon.alert.title.sustainedMemoryPressure")
    case .hungApplication:
      if let target = parsedHungAppTarget {
        return L10n.tr("daemon.alert.title.hungApplication", target.name)
      }
      return L10n.tr("daemon.alert.kind.hungApplication")
    case .realtimeMalwareThreat:
      return L10n.tr("daemon.alert.title.realtimeMalwareThreat")
    case .trashAppLeftovers:
      let appName = DaemonSummaryParser.extractTrashAppName(subjectKey: subjectKey)
      if let appName {
        return L10n.tr("daemon.notify.trashOffer.title", appName)
      }
      return L10n.tr("daemon.alert.kind.trashAppLeftovers")
    }
  }

  /// 返回适配当前应用语言的健康告警本地化详情说明。
  public var localizedDetail: String {
    switch kind {
    case .lowDiskSpace:
      if let parsed = DaemonSummaryParser.parseLowDiskDetail(detail) {
        return L10n.tr("daemon.alert.detail.lowDiskSpace", parsed.freeGB, parsed.percent)
      }
      return L10n.tr("daemon.alert.detail.lowDiskSpaceFallback")
    case .trashOverflow:
      if reclaimableBytes > 0 {
        let sizeText = ByteCountFormatter.string(
          fromByteCount: Int64(clamping: reclaimableBytes),
          countStyle: .file
        )
        return L10n.tr("daemon.alert.detail.trashOverflow", sizeText)
      }
      return L10n.tr("daemon.alert.detail.trashOverflowFallback")
    case .sustainedMemoryPressure:
      if let parsed = DaemonSummaryParser.parseMemoryPressureDetail(detail) {
        return L10n.tr(
          "daemon.alert.detail.sustainedMemoryPressure",
          parsed.percent,
          parsed.samples
        )
      }
      return L10n.tr("daemon.alert.detail.sustainedMemoryPressureFallback")
    case .hungApplication:
      if let target = parsedHungAppTarget {
        return L10n.tr("daemon.alert.detail.hungApplication", String(target.pid))
      }
      return L10n.tr("daemon.alert.detail.hungApplicationFallback")
    case .realtimeMalwareThreat:
      if let count = DaemonSummaryParser.parseLeadingInt64(detail), count > 0 {
        return L10n.tr("daemon.alert.detail.realtimeMalwareThreat", count)
      }
      return L10n.tr("daemon.alert.detail.realtimeMalwareThreatFallback")
    case .trashAppLeftovers:
      let sizeText = ByteCountFormatter.string(
        fromByteCount: Int64(clamping: reclaimableBytes),
        countStyle: .file
      )
      return L10n.tr("daemon.alert.detail.trashAppLeftovers", sizeText)
    }
  }
}

extension ScheduledTaskRule {
  /// 将只读计划任务最近一次执行摘要映射为原生双语本地化展示文本。
  public var localizedLastRunSummary: String? {
    guard let summary = lastRunSummary, !summary.isEmpty else { return nil }
    switch kind {
    case .smartCareSilentScan:
      if let parsed = DaemonSummaryParser.parseSmartCareSummary(summary) {
        return L10n.tr(
          "daemon.schedule.summary.smartCare",
          parsed.score,
          parsed.findings,
          parsed.reclaimable
        )
      }
      return L10n.tr("daemon.schedule.summary.smartCareFallback")
    case .malwareRuleDbCheck:
      if let parsed = DaemonSummaryParser.parseMalwareRuleSummary(summary) {
        return L10n.tr(
          "daemon.schedule.summary.malwareRuleCheck",
          parsed.version,
          parsed.rules,
          parsed.hashes,
          parsed.quarantined
        )
      }
      return L10n.tr("daemon.schedule.summary.malwareRuleCheckFallback")
    }
  }
}

/// 解析 Rust 守护进程生成的结构化英文摘要指标，供本地化双语格式化安全复用。
private enum DaemonSummaryParser {
  /// 从废纸篓告警主题键 `trash_app:<path>` 提取应用名称。
  static func extractTrashAppName(subjectKey: String) -> String? {
    guard subjectKey.hasPrefix("trash_app:") else { return nil }
    let rawPath = String(subjectKey.dropFirst("trash_app:".count))
    let filename = URL(fileURLWithPath: rawPath).deletingPathExtension().lastPathComponent
    return filename.isEmpty ? nil : filename
  }

  /// 从低磁盘详情文本解析剩余 GB 数值与百分比数值。
  static func parseLowDiskDetail(_ text: String) -> (freeGB: String, percent: String)? {
    guard
      let match = firstMatch(
        pattern: #"([0-9]+(?:\.[0-9]+)?)\s*GB.*?\(([0-9]+)%\)"#,
        in: text
      ),
      match.count == 2
    else { return nil }
    return (match[0], match[1])
  }

  /// 从持续内存压力详情文本解析内存占用百分比与连续采样次数。
  static func parseMemoryPressureDetail(_ text: String) -> (percent: String, samples: Int64)? {
    if let match = firstMatch(
      pattern: #"([0-9]+)%.*?([0-9]+)\s+consecutive"#,
      in: text
    ), match.count == 2, let samples = Int64(match[1]) {
      return (match[0], samples)
    }
    if let match = firstMatch(pattern: #"([0-9]+)%"#, in: text), match.count == 1 {
      return (match[0], 3)
    }
    return nil
  }

  /// 从文本开头解析非负整数计数。
  static func parseLeadingInt64(_ text: String) -> Int64? {
    guard let match = firstMatch(pattern: #"^([0-9]+)"#, in: text), match.count == 1 else {
      return nil
    }
    return Int64(match[0])
  }

  /// 从智能养护只读巡检摘要中提取健康评分、发现项数与格式化可回收空间文本。
  static func parseSmartCareSummary(
    _ text: String
  ) -> (score: Int64, findings: Int64, reclaimable: String)? {
    guard
      let match = firstMatch(
        pattern:
          #"health score\s+([0-9]+)/100,\s*([0-9]+)\s+finding\(s\),\s*([0-9]+(?:\.[0-9]+)?\s*(?:GB|MB|KB|B|bytes))\s+reclaimable"#,
        in: text
      ),
      match.count == 3,
      let score = Int64(match[0]),
      let findings = Int64(match[1])
    else { return nil }
    let reclaimableText = formatReclaimableToken(match[2])
    return (score, findings, reclaimableText)
  }

  /// 从恶意软件特征库只读核验摘要中提取版本号、规则数、哈希数与隔离区数量。
  static func parseMalwareRuleSummary(
    _ text: String
  ) -> (version: String, rules: Int64, hashes: Int64, quarantined: Int64)? {
    guard
      let match = firstMatch(
        pattern:
          #"DB\s+v([A-Za-z0-9._-]+)\s*\(([0-9]+)\s+rules,\s*([0-9]+)\s+hashes\),\s*([0-9]+)\s+quarantined"#,
        in: text
      ),
      match.count == 4,
      let rules = Int64(match[1]),
      let hashes = Int64(match[2]),
      let quarantined = Int64(match[3])
    else { return nil }
    return (match[0], rules, hashes, quarantined)
  }

  /// 将原始字节数标记格式化为易读容量单位，已是易读单位时原样返回。
  private static func formatReclaimableToken(_ raw: String) -> String {
    if let match = firstMatch(pattern: #"^([0-9]+)\s+bytes$"#, in: raw),
      match.count == 1,
      let bytes = UInt64(match[0])
    {
      return ByteCountFormatter.string(fromByteCount: Int64(clamping: bytes), countStyle: .file)
    }
    return raw
  }

  /// 执行单个正则表达式首次匹配并返回全部捕获组文本列表。
  private static func firstMatch(pattern: String, in text: String) -> [String]? {
    guard let regex = try? NSRegularExpression(pattern: pattern) else { return nil }
    let nsRange = NSRange(text.startIndex..<text.endIndex, in: text)
    guard let result = regex.firstMatch(in: text, range: nsRange) else { return nil }
    var captures: [String] = []
    for idx in 1..<result.numberOfRanges {
      let range = result.range(at: idx)
      guard range.location != NSNotFound, let swiftRange = Range(range, in: text) else {
        return nil
      }
      captures.append(String(text[swiftRange]))
    }
    return captures
  }
}
