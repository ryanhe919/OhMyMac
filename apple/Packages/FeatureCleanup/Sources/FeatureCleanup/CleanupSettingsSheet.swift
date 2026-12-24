// 提供深度清理扫描阈值、目录范围、启用规则与忽略列表的配置弹窗。

import AppKit
import OhMyMacCore
import OhMyMacUI
import SwiftUI

/// 允许用户编辑并保存深度清理规则、扫描目录与忽略路径的设置弹窗。
public struct CleanupSettingsSheet: View {
  @State var draft: CleanupConfig
  @State var preservedLanguagesInput: String
  private let onSave: (CleanupConfig) -> Void
  private let onReset: () -> Void
  private let onCancel: () -> Void

  /// 使用当前配置与保存、重置、取消回调初始化设置弹窗。
  public init(
    initialConfig: CleanupConfig,
    onSave: @escaping (CleanupConfig) -> Void,
    onReset: @escaping () -> Void,
    onCancel: @escaping () -> Void
  ) {
    _draft = State(initialValue: initialConfig)
    _preservedLanguagesInput = State(
      initialValue: initialConfig.preservedLanguages.joined(separator: ", ")
    )
    self.onSave = onSave
    self.onReset = onReset
    self.onCancel = onCancel
  }

  public var body: some View {
    ZStack {
      UnifiedAppBackdrop()

      VStack(spacing: 0) {
        HStack {
          VStack(alignment: .leading, spacing: 2) {
            Text(L10n.tr("cleanup.settings.title"))
              .font(.system(size: 17, weight: .semibold, design: .rounded))
            Text(L10n.tr("cleanup.settings.subtitle"))
              .font(.system(size: 12))
              .foregroundStyle(.secondary)
          }
          Spacer()
          GlassBubbleButton(
            systemImage: "xmark", tooltip: L10n.tr("common.close"), fixedWidth: 28, action: onCancel
          )
        }
        .padding(.horizontal, 20)
        .padding(.top, 18)
        .padding(.bottom, 12)

        OhMyMacScrollView {
          VStack(alignment: .leading, spacing: 14) {
            thresholdsCard
            projectRootsCard
            scanDirectoriesCard
            categoriesCard
            ignoredPathsCard
            advancedSlimmingCard
          }
          .padding(.horizontal, 20)
          .padding(.bottom, 16)
        }

        HStack(spacing: 10) {
          GlassBubbleButton(
            L10n.tr("cleanup.settings.restoreDefault"), systemImage: "arrow.counterclockwise"
          ) {
            draft = CleanupConfig()
            preservedLanguagesInput = ""
            onReset()
          }
          Spacer()
          GlassBubbleButton(L10n.tr("common.cancel"), systemImage: "xmark", action: onCancel)
          GlassBubbleButton(
            L10n.tr("cleanup.settings.save"),
            systemImage: "checkmark",
            tint: OhMyMacTheme.accentBlue,
            isProminent: true
          ) {
            draft.preservedLanguages = Self.parsePreservedLanguages(preservedLanguagesInput)
            onSave(draft)
          }
        }
        .padding(.horizontal, 20)
        .padding(.vertical, 14)
      }
    }
  }

  private var thresholdsCard: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 12) {
        Text(L10n.tr("cleanup.settings.thresholds"))
          .font(.system(size: 13.5, weight: .semibold))

        thresholdRow(
          title: L10n.tr("cleanup.settings.staleDays"),
          subtitle: L10n.tr("cleanup.settings.staleDaysHint"),
          valueText: L10n.tr("common.daysShort", Int(draft.staleProjectDays))
        ) {
          HStack(spacing: 5) {
            ForEach([14, 30, 60, 90, 180], id: \.self) { days in
              presetChip(
                L10n.tr("common.daysShort", days),
                isSelected: draft.staleProjectDays == UInt32(days)
              ) {
                draft.staleProjectDays = UInt32(days)
              }
            }
          }
        }

        thresholdRow(
          title: L10n.tr("cleanup.settings.dupMinSize"),
          subtitle: L10n.tr("cleanup.settings.dupMinSizeHint"),
          valueText: "\(max(draft.duplicateMinBytes / 1_048_576, 1)) MB"
        ) {
          HStack(spacing: 5) {
            ForEach([1, 5, 10, 50], id: \.self) { mb in
              presetChip(
                "\(mb) MB",
                isSelected: draft.duplicateMinBytes == UInt64(mb) * 1_048_576
              ) {
                draft.duplicateMinBytes = UInt64(mb) * 1_048_576
              }
            }
          }
        }

        thresholdRow(
          title: L10n.tr("cleanup.settings.dockerDays"),
          subtitle: L10n.tr("cleanup.settings.dockerDaysHint"),
          valueText: L10n.tr("common.daysShort", Int(draft.dockerUnusedDays))
        ) {
          HStack(spacing: 5) {
            ForEach([14, 30, 60, 90], id: \.self) { days in
              presetChip(
                L10n.tr("common.daysShort", days),
                isSelected: draft.dockerUnusedDays == UInt32(days)
              ) {
                draft.dockerUnusedDays = UInt32(days)
              }
            }
          }
        }

        thresholdRow(
          title: L10n.tr("cleanup.settings.largeMinSize"),
          subtitle: L10n.tr("cleanup.settings.largeMinSizeHint"),
          valueText: draft.largeFileMinBytes >= 1_073_741_824
            ? "\(draft.largeFileMinBytes / 1_073_741_824) GB"
            : "\(draft.largeFileMinBytes / 1_048_576) MB"
        ) {
          HStack(spacing: 5) {
            ForEach([(200, "200 MB"), (500, "500 MB"), (1024, "1 GB")], id: \.0) { mb, label in
              presetChip(
                label,
                isSelected: draft.largeFileMinBytes == UInt64(mb) * 1_048_576
              ) {
                draft.largeFileMinBytes = UInt64(mb) * 1_048_576
              }
            }
          }
        }

        thresholdRow(
          title: L10n.tr("cleanup.settings.largeDays"),
          subtitle: L10n.tr("cleanup.settings.largeDaysHint"),
          valueText: L10n.tr("common.daysShort", Int(draft.largeFileInactiveDays))
        ) {
          HStack(spacing: 5) {
            ForEach([30, 60, 90, 180], id: \.self) { days in
              presetChip(
                L10n.tr("common.daysShort", days),
                isSelected: draft.largeFileInactiveDays == UInt32(days)
              ) {
                draft.largeFileInactiveDays = UInt32(days)
              }
            }
          }
        }

        thresholdRow(
          title: L10n.tr("cleanup.settings.xcodeDays"),
          subtitle: L10n.tr("cleanup.settings.xcodeDaysHint"),
          valueText: L10n.tr("common.daysShort", Int(draft.xcodeDerivedDataDays))
        ) {
          HStack(spacing: 5) {
            ForEach([7, 14, 30, 60], id: \.self) { days in
              presetChip(
                L10n.tr("common.daysShort", days),
                isSelected: draft.xcodeDerivedDataDays == UInt32(days)
              ) {
                draft.xcodeDerivedDataDays = UInt32(days)
              }
            }
          }
        }
      }
    }
  }

  private var projectRootsCard: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 10) {
        HStack {
          VStack(alignment: .leading, spacing: 2) {
            Text(L10n.tr("cleanup.settings.projectRoots"))
              .font(.system(size: 13.5, weight: .semibold))
            Text(L10n.tr("cleanup.settings.projectRootsHint"))
              .font(.system(size: 11.5))
              .foregroundStyle(.secondary)
          }
          Spacer()
          GlassBubbleButton(
            L10n.tr("cleanup.settings.addFolder"), systemImage: "folder.badge.plus",
            tint: OhMyMacTheme.accentBlue
          ) {
            if let chosen = pickFolder(prompt: L10n.tr("cleanup.settings.chooseProjectRoot")) {
              if !draft.projectRoots.contains(chosen) {
                draft.projectRoots.append(chosen)
              }
            }
          }
        }

        Toggle(isOn: $draft.autoDetectProjectRoots) {
          Text(L10n.tr("cleanup.settings.autoDetectRoots"))
            .font(.system(size: 12))
        }

        if draft.projectRoots.isEmpty {
          Text(L10n.tr("cleanup.settings.noCustomRoots"))
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
        } else {
          directoryChipList(paths: draft.projectRoots) { path in
            draft.projectRoots.removeAll { $0 == path }
          }
        }
      }
    }
  }

  private var scanDirectoriesCard: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 10) {
        HStack {
          VStack(alignment: .leading, spacing: 2) {
            Text(L10n.tr("cleanup.settings.scanDirs"))
              .font(.system(size: 13.5, weight: .semibold))
            Text(L10n.tr("cleanup.settings.scanDirsHint"))
              .font(.system(size: 11.5))
              .foregroundStyle(.secondary)
          }
          Spacer()
          GlassBubbleButton(
            L10n.tr("cleanup.settings.addFolder"), systemImage: "folder.badge.plus",
            tint: OhMyMacTheme.brewAmber
          ) {
            if let chosen = pickFolder(prompt: L10n.tr("cleanup.settings.chooseScanDir")) {
              if !draft.scanDirectories.contains(chosen) {
                draft.scanDirectories.append(chosen)
              }
            }
          }
        }

        if draft.scanDirectories.isEmpty {
          Text(L10n.tr("cleanup.settings.noScanDirs"))
            .font(.system(size: 11.5))
            .foregroundStyle(OhMyMacTheme.brewAmber)
        } else {
          directoryChipList(paths: draft.scanDirectories) { path in
            draft.scanDirectories.removeAll { $0 == path }
          }
        }
      }
    }
  }

  private var categoriesCard: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 10) {
        Text(
          L10n.tr(
            "cleanup.settings.enabledRules", draft.enabledCategories.count,
            CleanupCategory.allCases.count)
        )
        .font(.system(size: 13.5, weight: .semibold))

        LazyVGrid(
          columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)],
          spacing: 8
        ) {
          ForEach(CleanupCategory.allCases) { category in
            let binding = Binding<Bool>(
              get: { draft.enabledCategories.contains(category) },
              set: { enabled in
                if enabled {
                  if !draft.enabledCategories.contains(category) {
                    draft.enabledCategories.append(category)
                  }
                } else {
                  draft.enabledCategories.removeAll { $0 == category }
                }
              }
            )
            Toggle(isOn: binding) {
              HStack(spacing: 6) {
                Image(systemName: category.systemImage)
                  .font(.system(size: 12))
                  .foregroundStyle(cleanupCategoryTint(category))
                  .frame(width: 16)
                Text(category.fullTitle)
                  .font(.system(size: 12))
                  .lineLimit(1)
              }
            }
            .toggleStyle(.checkbox)
            .frame(maxWidth: .infinity, alignment: .leading)
          }
        }
      }
    }
  }

  private var ignoredPathsCard: some View {
    GlassSurfaceCard(padding: 14, cornerRadius: 15) {
      VStack(alignment: .leading, spacing: 8) {
        HStack {
          Text(L10n.tr("cleanup.settings.ignoredList", draft.ignoredPaths.count))
            .font(.system(size: 13.5, weight: .semibold))
          Spacer()
          if !draft.ignoredPaths.isEmpty {
            Button(L10n.tr("cleanup.settings.clearIgnored")) {
              draft.ignoredPaths.removeAll()
            }
            .buttonStyle(.plain)
            .font(.system(size: 11.5, weight: .medium))
            .foregroundStyle(OhMyMacTheme.dangerCoral)
          }
        }

        if draft.ignoredPaths.isEmpty {
          Text(L10n.tr("cleanup.settings.noIgnored"))
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
        } else {
          directoryChipList(paths: draft.ignoredPaths) { path in
            draft.ignoredPaths.removeAll { $0 == path }
          }
        }
      }
    }
  }

  /// 构建单个阈值配置项的标题说明与右侧预设选项区。
  private func thresholdRow<Controls: View>(
    title: String,
    subtitle: String,
    valueText: String,
    @ViewBuilder controls: () -> Controls
  ) -> some View {
    HStack(alignment: .center, spacing: 12) {
      VStack(alignment: .leading, spacing: 2) {
        HStack(spacing: 6) {
          Text(title)
            .font(.system(size: 12.5, weight: .medium))
          Text(valueText)
            .font(.system(size: 11, weight: .semibold, design: .monospaced))
            .foregroundStyle(OhMyMacTheme.accentBlue)
            .padding(.horizontal, 6)
            .padding(.vertical, 1.5)
            .background(OhMyMacTheme.accentBlue.opacity(0.12), in: Capsule())
        }
        Text(subtitle)
          .font(.system(size: 11))
          .foregroundStyle(.secondary)
      }
      Spacer(minLength: 8)
      controls()
    }
  }

  /// 渲染单个阈值预设胶囊按钮。
  private func presetChip(_ label: String, isSelected: Bool, action: @escaping () -> Void)
    -> some View
  {
    Button(action: action) {
      Text(label)
        .font(.system(size: 11, weight: isSelected ? .semibold : .medium))
        .lineLimit(1)
        .fixedSize()
        .foregroundStyle(isSelected ? OhMyMacTheme.accentBlue : .secondary)
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(
          isSelected ? OhMyMacTheme.accentBlue.opacity(0.16) : Color.primary.opacity(0.055),
          in: Capsule()
        )
    }
    .buttonStyle(.plain)
  }

  /// 渲染带单项移除按钮的目录路径列表。
  private func directoryChipList(paths: [String], onRemove: @escaping (String) -> Void) -> some View
  {
    VStack(spacing: 5) {
      ForEach(paths, id: \.self) { path in
        HStack(spacing: 8) {
          Image(systemName: "folder")
            .font(.system(size: 11.5))
            .foregroundStyle(.secondary)
          TruncatedTooltipText(
            path,
            font: .system(size: 11.5, design: .monospaced),
            color: .primary,
            truncationMode: .middle
          )
          Spacer()
          Button {
            onRemove(path)
          } label: {
            Image(systemName: "minus.circle.fill")
              .font(.system(size: 13))
              .foregroundStyle(.secondary)
          }
          .buttonStyle(.plain)
          .help(L10n.tr("cleanup.settings.removePath"))
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 6)
        .background(
          Color.primary.opacity(0.045), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
      }
    }
  }

  /// 打开系统目录选择器并返回用户选定的目录路径。
  @MainActor
  private func pickFolder(prompt: String) -> String? {
    let panel = NSOpenPanel()
    panel.title = prompt
    panel.canChooseFiles = false
    panel.canChooseDirectories = true
    panel.allowsMultipleSelection = false
    panel.canCreateDirectories = false
    guard panel.runModal() == .OK, let url = panel.url else { return nil }
    return url.path
  }
}
