// 提供持久化 Cookie 站点白名单管理器弹窗与隐私痕迹不可逆清理二次确认表单。

import OhMyMacCore
import OhMyMacUI
import SwiftUI

private typealias Theme = OhMyMacTheme

/// 管理浏览器 Cookie 站点白名单域名新增与移除的模态弹窗视图。
struct CookieWhitelistSheet: View {
  @Bindable var store: PrivacyStore
  @State private var domainInput = ""

  var body: some View {
    VStack(alignment: .leading, spacing: 16) {
      headerSection
      inputRow

      if let err = store.whitelistError {
        Text(err)
          .font(.system(size: 12, weight: .medium))
          .foregroundStyle(Theme.dangerCoral)
      }

      domainsListSection

      HStack {
        Text(L10n.tr("privacy.whitelist.count", Int64(store.cookieWhitelist.count)))
          .font(.system(size: 11.5))
          .foregroundStyle(Theme.detail)
        Spacer()
        Button(L10n.tr("common.close")) {
          store.isWhitelistSheetPresented = false
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(store.isSavingWhitelist)
      }
    }
    .padding(22)
    .frame(width: 500)
    .macSheetSurface()
    .interactiveDismissDisabled(store.isSavingWhitelist)
  }

  private var headerSection: some View {
    HStack(alignment: .top, spacing: 12) {
      Image(systemName: "person.badge.key.fill")
        .font(.system(size: 20, weight: .semibold))
        .foregroundStyle(Theme.storeIndigo)
        .frame(width: 40, height: 40)
        .background(
          Theme.storeIndigo.opacity(0.14),
          in: RoundedRectangle(cornerRadius: 11, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 4) {
        Text(L10n.tr("privacy.whitelist.title"))
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(L10n.tr("privacy.whitelist.subtitle"))
          .font(.system(size: 12.5))
          .foregroundStyle(Theme.detail)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var inputRow: some View {
    HStack(spacing: 8) {
      TextField(L10n.tr("privacy.whitelist.inputPlaceholder"), text: $domainInput)
        .textFieldStyle(.roundedBorder)
        .disabled(store.isSavingWhitelist)
        .onSubmit {
          submitDomain()
        }

      Button(L10n.tr("privacy.whitelist.addButton")) {
        submitDomain()
      }
      .buttonStyle(MacButtonStyle(.primary))
      .disabled(
        store.isSavingWhitelist
          || domainInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
      )
    }
  }

  private var domainsListSection: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14) {
      if store.cookieWhitelist.isEmpty {
        Text(L10n.tr("privacy.whitelist.empty"))
          .font(.system(size: 12))
          .foregroundStyle(Theme.detail)
          .frame(maxWidth: .infinity, alignment: .leading)
          .padding(.vertical, 8)
      } else {
        ScrollView {
          VStack(spacing: 8) {
            ForEach(store.cookieWhitelist, id: \.self) { domain in
              HStack(spacing: 10) {
                Image(systemName: "checkmark.shield.fill")
                  .font(.system(size: 12.5))
                  .foregroundStyle(Theme.safeEmerald)
                Text(domain)
                  .font(.system(size: 12.5, weight: .medium, design: .monospaced))
                  .foregroundStyle(Theme.ink)
                Spacer()
                Button(L10n.tr("settings.ignoreRemove")) {
                  Task { await store.removeWhitelistDomain(domain) }
                }
                .buttonStyle(MacButtonStyle(.link))
                .disabled(store.isSavingWhitelist)
              }
            }
          }
        }
        .frame(maxHeight: 200)
      }
    }
  }

  /// 提交输入框域名至持久化 Cookie 白名单并在成功后清空输入框。
  private func submitDomain() {
    let raw = domainInput
    Task {
      let added = await store.addWhitelistDomain(raw)
      if added {
        domainInput = ""
      }
    }
  }
}

/// 展示固定清理快照明细、不可撤销提示、白名单保留承诺与内联错误反馈的二次确认弹窗视图。
struct PrivacyCleanConfirmSheet: View {
  @Bindable var store: PrivacyStore
  @Environment(\.aiReviewCoordinator) private var aiCoordinator

  var body: some View {
    VStack(alignment: .leading, spacing: 14) {
      headerSection
      frozenItemsSection
      irreversibleWarningCard

      if store.frozenPreservedCookies > 0 && !store.cookieWhitelist.isEmpty {
        GlassSurfaceCard(padding: 12, cornerRadius: 14, tint: Theme.safeEmerald) {
          HStack(spacing: 10) {
            Image(systemName: "checkmark.shield.fill")
              .foregroundStyle(Theme.safeEmerald)
            Text(
              L10n.tr(
                "privacy.confirm.whitelistGuarantee",
                Int64(store.cookieWhitelist.count),
                Int64(store.frozenPreservedCookies)
              )
            )
            .font(.system(size: 12, weight: .medium))
            .foregroundStyle(Theme.ink)
            .fixedSize(horizontal: false, vertical: true)
          }
        }
      }

      if let error = store.lastError {
        GlassSurfaceCard(padding: 11, cornerRadius: 12, tint: Theme.dangerCoral) {
          HStack(spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
              .foregroundStyle(Theme.dangerCoral)
            Text(error)
              .font(.system(size: 12))
              .foregroundStyle(Theme.ink)
              .fixedSize(horizontal: false, vertical: true)
          }
        }
      }

      HStack {
        Spacer()
        Button(L10n.tr("common.cancel")) {
          store.cancelCleanConfirmation()
        }
        .buttonStyle(MacButtonStyle(.secondary))
        .disabled(store.isCleaning)

        Button(
          store.isCleaning
            ? L10n.tr("privacy.confirm.executing")
            : L10n.tr("privacy.confirm.execute", Int64(store.frozenCleanFindings.count))
        ) {
          Task { await store.confirmClean() }
        }
        .buttonStyle(MacButtonStyle(.destructive))
        .disabled(store.isCleaning || store.frozenCleanFindings.isEmpty)
      }
    }
    .padding(22)
    .frame(width: 520)
    .macSheetSurface()
    .interactiveDismissDisabled(store.isCleaning)
  }

  private var headerSection: some View {
    HStack(alignment: .top, spacing: 12) {
      Image(systemName: "trash.circle.fill")
        .font(.system(size: 22, weight: .semibold))
        .foregroundStyle(Theme.dangerCoral)
        .frame(width: 40, height: 40)
        .background(
          Theme.dangerCoral.opacity(0.14),
          in: RoundedRectangle(cornerRadius: 11, style: .continuous)
        )

      VStack(alignment: .leading, spacing: 4) {
        Text(L10n.tr("privacy.confirm.title"))
          .font(.system(size: 16, weight: .semibold))
          .foregroundStyle(Theme.ink)
        Text(
          L10n.tr(
            "privacy.confirm.subtitle",
            Int64(store.frozenCleanFindings.count),
            ProtectionFormatting.formatBytes(store.frozenTotalBytes)
          )
        )
        .font(.system(size: 12.5))
        .foregroundStyle(Theme.detail)
        .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var irreversibleWarningCard: some View {
    GlassSurfaceCard(padding: 11, cornerRadius: 12, tint: Theme.brewAmber) {
      HStack(alignment: .top, spacing: 8) {
        Image(systemName: "exclamationmark.triangle.fill")
          .font(.system(size: 13))
          .foregroundStyle(Theme.brewAmber)
        Text(L10n.tr("privacy.confirm.irreversibleWarning"))
          .font(.system(size: 12))
          .foregroundStyle(Theme.ink)
          .fixedSize(horizontal: false, vertical: true)
      }
    }
  }

  private var frozenItemsSection: some View {
    GlassSurfaceCard(padding: 12, cornerRadius: 14) {
      ScrollView {
        VStack(alignment: .leading, spacing: 8) {
          ForEach(store.frozenCleanFindings) { finding in
            HStack(spacing: 8) {
              Image(systemName: finding.category.systemImage)
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(Theme.accentBlue)
                .frame(width: 18)
              Text(finding.title)
                .font(.system(size: 12.5, weight: .medium))
                .foregroundStyle(Theme.ink)
                .lineLimit(1)
              if let aiCoordinator,
                let verdict = aiCoordinator.verdict(
                  for: ProtectionAIReviewSupport.privacyFindingItemID(for: finding),
                  in: .protectionPrivacy
                )
              {
                ProtectionAIVerdictBadge(verdict: verdict, compact: true)
              }
              Spacer()
              if finding.sizeBytes > 0 {
                Text(ProtectionFormatting.formatBytes(finding.sizeBytes))
                  .font(.system(size: 11.5, weight: .medium))
                  .foregroundStyle(Theme.detail)
                  .monospacedDigit()
              }
            }
          }
        }
      }
      .frame(maxHeight: 180)
    }
  }
}
