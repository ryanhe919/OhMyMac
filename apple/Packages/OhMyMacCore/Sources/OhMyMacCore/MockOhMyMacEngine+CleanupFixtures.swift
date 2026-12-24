// 提供模拟核心引擎所需的深度清理示例候选项与扫描报告构造方法
import Foundation

extension MockOhMyMacEngine {
  public static let emptyCleanupReport = makeReport(  // 空深度清理扫描报告常量
    items: [], dockerRuntime: nil, dockerAvailable: false)

  public static let sampleCleanupItems: [CleanupItem] = [  // 示例深度清理候选项集合
    CleanupItem(
      id: "stale:/Users/heyufan/Projects/legacy-nlp-pipeline/.venv",
      category: .staleProjectArtifacts,
      subcategory: "Python (.venv)",
      title: "legacy-nlp-pipeline / .venv",
      targetPath: "/Users/heyufan/Projects/legacy-nlp-pipeline/.venv",
      resourceID: "/Users/heyufan/Projects/legacy-nlp-pipeline/.venv",
      sizeBytes: 3_420_000_000,
      inactiveDays: 87,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "项目「legacy-nlp-pipeline」已 87 天未修改源码（阈值 30 天），且无运行进程/常驻服务占用",
      rebuildHint:
        "可用 `uv sync` / `python -m venv .venv && pip install -r requirements.txt` 重建虚拟环境",
      groupID: "project:/Users/heyufan/Projects/legacy-nlp-pipeline",
      groupTitle: "休眠项目 · legacy-nlp-pipeline（87 天未开发）",
      projectRoot: "/Users/heyufan/Projects/legacy-nlp-pipeline",
      metadataNotes: ["语言/工具：Python", "源码已休眠：87 天", "活跃检测：无运行进程、Launchd 服务或容器挂载"]
    ),
    CleanupItem(
      id: "stale:/Users/heyufan/Projects/old-admin-portal/node_modules",
      category: .staleProjectArtifacts,
      subcategory: "Node.js (node_modules)",
      title: "old-admin-portal / node_modules",
      targetPath: "/Users/heyufan/Projects/old-admin-portal/node_modules",
      resourceID: "/Users/heyufan/Projects/old-admin-portal/node_modules",
      sizeBytes: 1_180_000_000,
      inactiveDays: 142,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "项目「old-admin-portal」已 142 天未修改源码（阈值 30 天），且无运行进程/常驻服务占用",
      rebuildHint: "可通过 `npm ci` / `pnpm install` 一键恢复依赖",
      groupID: "project:/Users/heyufan/Projects/old-admin-portal",
      groupTitle: "休眠项目 · old-admin-portal（142 天未开发）",
      projectRoot: "/Users/heyufan/Projects/old-admin-portal",
      metadataNotes: ["语言/工具：Node.js", "源码已休眠：142 天", "活跃检测：无运行进程、Launchd 服务或容器挂载"]
    ),
    CleanupItem(
      id: "stale:/Users/heyufan/Projects/home-gateway-daemon/.venv",
      category: .staleProjectArtifacts,
      subcategory: "Python (.venv)",
      title: "home-gateway-daemon / .venv",
      targetPath: "/Users/heyufan/Projects/home-gateway-daemon/.venv",
      resourceID: "/Users/heyufan/Projects/home-gateway-daemon/.venv",
      sizeBytes: 640_000_000,
      inactiveDays: 195,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "项目已 195 天未修改，但检测到正在运行或已配置为本地服务，已自动保护",
      rebuildHint: "该目录正在被本地常驻服务使用，禁止自动清理",
      groupID: "project:/Users/heyufan/Projects/home-gateway-daemon",
      groupTitle: "休眠项目 · home-gateway-daemon（195 天未开发 · 运行中保护）",
      projectRoot: "/Users/heyufan/Projects/home-gateway-daemon",
      protectionReason: "依赖目录正在被使用：运行中进程 python3 (PID 4182) & Launchd (com.local.gateway)",
      metadataNotes: ["语言/工具：Python", "保护状态：活跃服务已锁定"]
    ),
    CleanupItem(
      id: "dup:9f82ab10:/Users/heyufan/Documents/Architecture-Slides-2026.pdf",
      category: .duplicateFiles,
      subcategory: "建议保留副本",
      title: "Architecture-Slides-2026.pdf",
      targetPath: "/Users/heyufan/Documents/Architecture-Slides-2026.pdf",
      resourceID: "/Users/heyufan/Documents/Architecture-Slides-2026.pdf",
      sizeBytes: 245_000_000,
      inactiveDays: 45,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "同组共 2 份完全一致文件（BLAKE3 校验一致），建议保留此份为主副本",
      rebuildHint: "移入废纸篓可随时还原，且同组至少保留 1 份主副本",
      groupID: "dup:9f82ab10:245000000",
      groupTitle: "完全一致文件 · Architecture-Slides-2026.pdf（共 2 份）",
      isGroupPrimary: true,
      metadataNotes: ["BLAKE3：9f82ab104c11…", "同组副本数：2"]
    ),
    CleanupItem(
      id: "dup:9f82ab10:/Users/heyufan/Downloads/Architecture-Slides-2026 (1).pdf",
      category: .duplicateFiles,
      subcategory: "完全重复副本",
      title: "Architecture-Slides-2026 (1).pdf",
      targetPath: "/Users/heyufan/Downloads/Architecture-Slides-2026 (1).pdf",
      resourceID: "/Users/heyufan/Downloads/Architecture-Slides-2026 (1).pdf",
      sizeBytes: 245_000_000,
      inactiveDays: 42,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "与主副本「Architecture-Slides-2026.pdf」字节 100% 一致，可安全移入废纸篓释放空间",
      rebuildHint: "移入废纸篓可随时还原，且同组至少保留 1 份主副本",
      groupID: "dup:9f82ab10:245000000",
      groupTitle: "完全一致文件 · Architecture-Slides-2026.pdf（共 2 份）",
      isGroupPrimary: false,
      metadataNotes: ["BLAKE3：9f82ab104c11…", "同组副本数：2"]
    ),
    CleanupItem(
      id: "installer:/Users/heyufan/Downloads/Docker-4.38.1-arm64.dmg",
      category: .oldInstallers,
      subcategory: "最新安装包（保留）",
      title: "Docker-4.38.1-arm64.dmg",
      targetPath: "/Users/heyufan/Downloads/Docker-4.38.1-arm64.dmg",
      resourceID: "/Users/heyufan/Downloads/Docker-4.38.1-arm64.dmg",
      sizeBytes: 685_000_000,
      inactiveDays: 12,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "该组共 2 个安装包，此文件为最新版本（v4.38.1），默认保留",
      groupID: "installer:docker",
      groupTitle: "多版本安装包 · Docker（共 2 个）",
      isGroupPrimary: true,
      metadataNotes: ["软件归组：Docker", "识别版本：v4.38.1", "格式：.dmg"]
    ),
    CleanupItem(
      id: "installer:/Users/heyufan/Downloads/Docker-4.35.0-arm64.dmg",
      category: .oldInstallers,
      subcategory: "旧版本安装包 (.dmg)",
      title: "Docker-4.35.0-arm64.dmg",
      targetPath: "/Users/heyufan/Downloads/Docker-4.35.0-arm64.dmg",
      resourceID: "/Users/heyufan/Downloads/Docker-4.35.0-arm64.dmg",
      sizeBytes: 662_000_000,
      inactiveDays: 78,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "已存在更新版本安装包（v4.38.1），此旧版本（v4.35.0）可移入废纸篓",
      rebuildHint: "移入废纸篓可随时恢复",
      groupID: "installer:docker",
      groupTitle: "多版本安装包 · Docker（共 2 个）",
      isGroupPrimary: false,
      metadataNotes: ["软件归组：Docker", "识别版本：v4.35.0", "格式：.dmg"]
    ),
    CleanupItem(
      id: "docker:image:8b3f29c1a014",
      category: .dockerSlimming,
      subcategory: "超期未用镜像",
      title: "pytorch/pytorch:2.4.0-cuda12.1",
      targetPath: "docker://image/8b3f29c1a014",
      resourceID: "sha256:8b3f29c1a014abcdef",
      sizeBytes: 4_850_000_000,
      inactiveDays: 112,
      risk: .safe,
      action: .dockerImageRemove,
      recommendedSelected: true,
      reason: "不被任何容器（含已停止容器）依赖，且已创建 112 天未更新（阈值 30 天）",
      rebuildHint: "若后续需要可通过 `docker pull` 重新拉取（不可移入废纸篓）",
      groupID: "docker:images",
      groupTitle: "Docker 闲置镜像（OrbStack）",
      metadataNotes: ["运行时：OrbStack", "Image ID：8b3f29c1a014", "容器依赖数：0"]
    ),
    CleanupItem(
      id: "docker:volume:old_pg15_staging_data",
      category: .dockerSlimming,
      subcategory: "孤立数据卷 (Volume)",
      title: "old_pg15_staging_data",
      targetPath: "docker://volume/old_pg15_staging_data",
      resourceID: "old_pg15_staging_data",
      sizeBytes: 1_920_000_000,
      risk: .reviewRequired,
      action: .dockerVolumeRemove,
      recommendedSelected: false,
      reason: "未被任何容器挂载的孤立数据卷；可能包含历史数据库或持久化数据，请确认不再需要后再清理",
      rebuildHint: "警告：Docker 数据卷删除不可撤销，无法从废纸篓找回",
      groupID: "docker:volumes",
      groupTitle: "Docker 孤立数据卷（OrbStack）",
      metadataNotes: ["运行时：OrbStack", "驱动：local", "容器挂载数：0"]
    ),
    CleanupItem(
      id: "docker:build_cache",
      category: .dockerSlimming,
      subcategory: "BuildKit 构建缓存",
      title: "Docker Buildx / BuildKit 构建缓存",
      targetPath: "docker://build-cache",
      resourceID: "docker:build_cache",
      sizeBytes: 2_340_000_000,
      risk: .safe,
      action: .dockerBuildCachePrune,
      recommendedSelected: true,
      reason: "镜像构建阶段产生的可回收缓存层，清理不影响任何已构建镜像和运行容器",
      rebuildHint: "下次执行 `docker build` 时会自动按需重新缓存层",
      metadataNotes: ["运行时：OrbStack", "执行命令：docker builder prune --force"]
    ),
    CleanupItem(
      id: "devcache:uv_cache",
      category: .devToolCaches,
      subcategory: "Python (uv)",
      title: "uv 包与 Wheel 缓存",
      targetPath: "/Users/heyufan/.cache/uv",
      resourceID: "/Users/heyufan/.cache/uv",
      sizeBytes: 2_680_000_000,
      inactiveDays: 5,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Astral uv 全局包缓存，随项目增多容易累积数 GB 至数十 GB",
      rebuildHint: "下次运行 `uv sync` / `uv pip install` 自动重新拉取",
      metadataNotes: ["工具链：Python (uv)", "类型：全局包管理下载缓存"]
    ),
    CleanupItem(
      id: "xcode:derived:/Users/heyufan/Library/Developer/Xcode/DerivedData/OldApp-xyz",
      category: .xcodeAppleDev,
      subcategory: "Xcode DerivedData",
      title: "DerivedData · OldApp",
      targetPath: "/Users/heyufan/Library/Developer/Xcode/DerivedData/OldApp-xyz",
      resourceID: "/Users/heyufan/Library/Developer/Xcode/DerivedData/OldApp-xyz",
      sizeBytes: 3_150_000_000,
      inactiveDays: 38,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Xcode 索引与增量编译缓存，已 38 天未更新（阈值 14 天），可安全清理",
      rebuildHint: "Xcode 打开工程编译时会自动重新生成 DerivedData",
      metadataNotes: ["闲置阈值：14 天"]
    ),
    CleanupItem(
      id: "ai:hf:models--Qwen--Qwen2.5-14B-Instruct",
      category: .aiModelsAndCaches,
      subcategory: "Hugging Face 模型",
      title: "Qwen/Qwen2.5-14B-Instruct",
      targetPath: "/Users/heyufan/.cache/huggingface/hub/models--Qwen--Qwen2.5-14B-Instruct",
      resourceID: "/Users/heyufan/.cache/huggingface/hub/models--Qwen--Qwen2.5-14B-Instruct",
      sizeBytes: 8_940_000_000,
      inactiveDays: 64,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "本地 Hugging Face 模型权重缓存（Qwen/Qwen2.5-14B-Instruct），若不再使用可移入废纸篓释放空间",
      rebuildHint: "移入废纸篓可还原；重新加载时可从 Hugging Face 重新下载",
      metadataNotes: ["仓库：Qwen/Qwen2.5-14B-Instruct"]
    ),
    CleanupItem(
      id: "orphan:/Users/heyufan/Library/Application Support/LegacySketchHelper",
      category: .orphanedAppLeftovers,
      subcategory: "Library/Application Support",
      title: "LegacySketchHelper",
      targetPath: "/Users/heyufan/Library/Application Support/LegacySketchHelper",
      resourceID: "/Users/heyufan/Library/Application Support/LegacySketchHelper",
      sizeBytes: 412_000_000,
      inactiveDays: 210,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "在 ~/Library/Application Support 中发现疑似已卸载应用残留（启发式检测请人工确认）",
      rebuildHint: "移入废纸篓可随时还原",
      metadataNotes: ["位置：~/Library/Application Support", "置信度：启发式（需人工复核）"]
    ),
    CleanupItem(
      id: "large:/Users/heyufan/Downloads/ubuntu-22.04-desktop-arm64.iso",
      category: .largeOldFiles,
      subcategory: "陈旧大文件 (.iso)",
      title: "ubuntu-22.04-desktop-arm64.iso",
      targetPath: "/Users/heyufan/Downloads/ubuntu-22.04-desktop-arm64.iso",
      resourceID: "/Users/heyufan/Downloads/ubuntu-22.04-desktop-arm64.iso",
      sizeBytes: 2_180_000_000,
      inactiveDays: 165,
      risk: .reviewRequired,
      action: .moveToTrash,
      recommendedSelected: false,
      reason: "单个文件体积超过 500 MB 且已 165 天未修改（阈值 90 天），请按需确认是否归档或清理",
      rebuildHint: "移入废纸篓可随时还原",
      metadataNotes: ["文件格式：.iso", "距上次修改：165 天"]
    ),
    CleanupItem(
      id: "syscache:chrome_cache",
      category: .systemAndAppCaches,
      subcategory: "Google Chrome",
      title: "Chrome 网页与媒体缓存",
      targetPath: "/Users/heyufan/Library/Caches/Google/Chrome",
      resourceID: "/Users/heyufan/Library/Caches/Google/Chrome",
      sizeBytes: 790_000_000,
      inactiveDays: 1,
      risk: .safe,
      action: .moveToTrash,
      recommendedSelected: true,
      reason: "Chrome 临时网页缓存（不影响书签、密码与登录态），重新访问网页自动重建",
      rebuildHint: "可安全重建的缓存；移入废纸篓可撤销",
      metadataNotes: ["应用/来源：Google Chrome"]
    ),
    CleanupItem(
      id: "advisory:tm_snapshots",
      category: .systemAndAppCaches,
      subcategory: "Time Machine 本地快照",
      title: "检测到 3 个本地 Time Machine APFS 快照",
      targetPath: "/",
      resourceID: "advisory:tm_snapshots",
      sizeBytes: 0,
      risk: .protected,
      action: .advisoryOnly,
      recommendedSelected: false,
      reason: "本地快照会占用 macOS「可清除空间」，磁盘紧张时系统通常自动回收；如需立即释放可用 `tmutil deletelocalsnapshots` 按需清理",
      protectionReason: "系统快照只读提醒，需由用户在终端或时间机器中按需管理",
      metadataNotes: ["快照数量：3"]
    ),
  ]

  public static let sampleCleanupReport = makeReport(  // 示例深度清理完整扫描报告
    items: sampleCleanupItems,
    dockerRuntime: "OrbStack",
    dockerAvailable: true
  )

  /// 按候选项集合汇总计算分类统计并生成深度清理报告
  public static func makeReport(
    items: [CleanupItem],
    dockerRuntime: String?,
    dockerAvailable: Bool
  ) -> CleanupScanReport {
    var summaries: [CategorySummary] = []
    var totalReclaimable: UInt64 = 0
    var safeReclaimable: UInt64 = 0

    for cat in CleanupCategory.allCases {
      var count: UInt32 = 0
      var bytes: UInt64 = 0
      var protectedCount: UInt32 = 0

      for item in items where item.category == cat {
        count += 1
        if item.risk == .protected || item.action == .advisoryOnly {
          protectedCount += 1
          continue
        }
        if item.isGroupPrimary { continue }
        bytes += item.sizeBytes
        if item.recommendedSelected {
          safeReclaimable += item.sizeBytes
        }
      }
      totalReclaimable += bytes
      summaries.append(
        CategorySummary(
          category: cat,
          itemCount: count,
          reclaimableBytes: bytes,
          protectedCount: protectedCount,
          statusNote: cat == .dockerSlimming
            ? (dockerAvailable ? "已连接 \(dockerRuntime ?? "Docker")" : "Docker 未运行")
            : nil
        )
      )
    }

    return CleanupScanReport(
      items: items,
      categorySummaries: summaries,
      totalReclaimableBytes: totalReclaimable,
      safeReclaimableBytes: safeReclaimable,
      scannedProjectRoots: ["/Users/heyufan/Projects"],
      scannedDirectories: ["/Users/heyufan/Documents", "/Users/heyufan/Downloads"],
      dockerRuntime: dockerRuntime,
      dockerAvailable: dockerAvailable,
      warnings: [],
      durationMs: 420
    )
  }
}
