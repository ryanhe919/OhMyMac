/**
 * OhMyMac Browser Care — Pure Local Tab Analyzer & URL Sanitizer.
 *
 * Privacy invariant:
 * - Strictly strips username, password, query strings, and URL fragments.
 * - Never inspects cookies, DOM, webpage bodies, forms, or browsing history.
 * - Protects active, pinned, audible, non-auto-discardable, and internal browser tabs.
 */

export const DEFAULT_MIN_IDLE_MINUTES = 30;
export const MIN_IDLE_MINUTES_BOUND = 1;
export const MAX_IDLE_MINUTES_BOUND = 10080;

const ALLOWED_WEB_PROTOCOLS = new Set(["http:", "https:"]);
const SAFE_DOMAIN_REGEX = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/;
const PROTECTED_SCHEMES = new Set([
  "chrome:",
  "arc:",
  "edge:",
  "brave:",
  "about:",
  "file:",
  "chrome-extension:",
  "devtools:",
  "view-source:",
  "data:",
  "javascript:",
  "blob:",
]);

/**
 * Validate and normalize a DNS/IPv4 domain label consistently with the native host protocol.
 *
 * @param {unknown} rawDomain
 * @returns {string | null}
 */
export function normalizeSafeDomain(rawDomain) {
  if (typeof rawDomain !== "string") return null;
  const normalized = rawDomain.trim().toLowerCase();
  if (!normalized || normalized.length > 253) return null;
  if (normalized.includes("..") || !SAFE_DOMAIN_REGEX.test(normalized)) return null;
  return normalized;
}

/**
 * Clamp idle minutes threshold into safe positive integer bounds.
 *
 * @param {unknown} rawMinutes
 * @returns {number}
 */
export function normalizeIdleMinutes(rawMinutes) {
  const num = Number(rawMinutes);
  if (!Number.isFinite(num)) {
    return DEFAULT_MIN_IDLE_MINUTES;
  }
  const rounded = Math.floor(num);
  if (rounded < MIN_IDLE_MINUTES_BOUND) {
    return MIN_IDLE_MINUTES_BOUND;
  }
  if (rounded > MAX_IDLE_MINUTES_BOUND) {
    return MAX_IDLE_MINUTES_BOUND;
  }
  return rounded;
}

/**
 * Sanitize a raw tab URL so zero credentials, query params, or fragments leave the browser.
 *
 * @param {unknown} rawUrl
 * @returns {{
 *   isWebUrl: boolean,
 *   isProtectedScheme: boolean,
 *   domain: string,
 *   canonicalKey: string,
 *   displayPath: string
 * }}
 */
export function sanitizeTabUrl(rawUrl) {
  if (typeof rawUrl !== "string") {
    return {
      isWebUrl: false,
      isProtectedScheme: true,
      domain: "",
      canonicalKey: "",
      displayPath: "",
    };
  }

  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      isWebUrl: false,
      isProtectedScheme: true,
      domain: "",
      canonicalKey: "",
      displayPath: "",
    };
  }

  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      isWebUrl: false,
      isProtectedScheme: true,
      domain: "",
      canonicalKey: "",
      displayPath: "",
    };
  }

  const protocol = parsed.protocol.toLowerCase();
  if (PROTECTED_SCHEMES.has(protocol) || !ALLOWED_WEB_PROTOCOLS.has(protocol)) {
    return {
      isWebUrl: false,
      isProtectedScheme: true,
      domain: "",
      canonicalKey: "",
      displayPath: "",
    };
  }

  const rawHost = parsed.hostname.toLowerCase();
  if (!rawHost) {
    return {
      isWebUrl: false,
      isProtectedScheme: true,
      domain: "",
      canonicalKey: "",
      displayPath: "",
    };
  }

  const domain = normalizeSafeDomain(rawHost) ?? "";
  const portSuffix = parsed.port ? `:${parsed.port}` : "";
  let pathname = parsed.pathname || "/";
  if (pathname.length > 1 && pathname.endsWith("/")) {
    pathname = pathname.slice(0, -1);
  }

  const canonicalKey = `${protocol}//${rawHost}${portSuffix}${pathname}`;
  const displayPath = pathname;

  return {
    isWebUrl: true,
    isProtectedScheme: false,
    domain,
    canonicalKey,
    displayPath,
  };
}

const TRACKING_QUERY_PARAMS = new Set([
  "fbclid",
  "gclid",
  "dclid",
  "gbraid",
  "wbraid",
  "msclkid",
  "mc_cid",
  "mc_eid",
  "igshid",
  "spm",
  "ref_src",
  "si",
  "_hsenc",
  "_hsmi",
]);

/**
 * Determine whether a query parameter is a known marketing/tracking parameter
 * that should be ignored when checking local tab duplication.
 *
 * @param {string} key
 * @returns {boolean}
 */
function isTrackingQueryParam(key) {
  const lower = String(key ?? "").toLowerCase();
  return lower.startsWith("utm_") || TRACKING_QUERY_PARAMS.has(lower);
}

/**
 * Build a local-only deduplication key that strips credentials and known tracking
 * parameters while preserving meaningful query parameters and SPA hash routes.
 * Never transmitted over Native Messaging telemetry.
 *
 * @param {string} rawUrl
 * @param {{ isWebUrl: boolean, canonicalKey: string }} sanitized
 * @returns {string}
 */
function buildLocalDedupKey(rawUrl, sanitized) {
  if (!sanitized.isWebUrl || !sanitized.canonicalKey) {
    return "";
  }
  let parsed;
  try {
    parsed = new URL(String(rawUrl).trim());
  } catch {
    return sanitized.canonicalKey;
  }

  const keptParams = [];
  for (const [k, v] of parsed.searchParams.entries()) {
    if (!isTrackingQueryParam(k)) {
      keptParams.push([k, v]);
    }
  }
  keptParams.sort((a, b) => (a[0] === b[0] ? a[1].localeCompare(b[1]) : a[0].localeCompare(b[0])));

  const queryPart =
    keptParams.length > 0
      ? `?${keptParams.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&")}`
      : "";
  const hashPart = parsed.hash && parsed.hash.length > 1 ? parsed.hash : "";
  return `${sanitized.canonicalKey}${queryPart}${hashPart}`;
}

/**
 * Resolve the best last-active epoch timestamp (ms) for a tab.
 *
 * @param {object} tab
 * @param {Record<string, number> | Map<number, number>} lastActiveMap
 * @returns {number}
 */
function resolveLastActiveMs(tab, lastActiveMap) {
  let tracked = 0;
  if (lastActiveMap instanceof Map) {
    tracked = Number(lastActiveMap.get(tab.id) ?? 0);
  } else if (lastActiveMap && typeof lastActiveMap === "object") {
    tracked = Number(lastActiveMap[String(tab.id)] ?? lastActiveMap[tab.id] ?? 0);
  }
  const fromBrowser = Number(tab.lastAccessed ?? 0);
  const safeTracked = Number.isFinite(tracked) && tracked > 0 ? tracked : 0;
  const safeBrowser = Number.isFinite(fromBrowser) && fromBrowser > 0 ? fromBrowser : 0;
  return Math.max(safeTracked, safeBrowser);
}

/**
 * Compare two tabs in the same duplicate group; negative means `a` has higher keep priority.
 * Priority: active > pinned > audible > most recently accessed > lowest tab ID.
 *
 * @param {object} a
 * @param {object} b
 * @returns {number}
 */
function compareKeepPriority(a, b) {
  if (a.active !== b.active) return a.active ? -1 : 1;
  if (a.pinned !== b.pinned) return a.pinned ? -1 : 1;
  if (a.audible !== b.audible) return a.audible ? -1 : 1;
  if (a.lastActiveMs !== b.lastActiveMs) return b.lastActiveMs - a.lastActiveMs;
  return a.id - b.id;
}

/**
 * Determine if a normalized tab record is protected from automated closure.
 *
 * @param {object} entry
 * @returns {boolean}
 */
function isProtectedEntry(entry) {
  return (
    entry.active ||
    entry.pinned ||
    entry.audible ||
    !entry.sanitized.isWebUrl ||
    entry.sanitized.isProtectedScheme
  );
}

/**
 * Analyze all browser tabs locally and compute summary counters, duplicate candidates,
 * inactive discard candidates, and domain aggregates.
 *
 * @param {Array<object>} rawTabs
 * @param {{ nowMs?: number, minIdleMinutes?: number, lastActiveByTabId?: Record<string, number> | Map<number, number> }} [options]
 */
export function analyzeTabs(rawTabs, options = {}) {
  const tabs = Array.isArray(rawTabs) ? rawTabs : [];
  const nowMs = Number.isFinite(options.nowMs) ? options.nowMs : Date.now();
  const minIdleMinutes = normalizeIdleMinutes(options.minIdleMinutes);
  const minIdleMs = minIdleMinutes * 60_000;
  const lastActiveMap = options.lastActiveByTabId ?? {};

  let activeTabs = 0;
  let pinnedTabs = 0;
  let audibleTabs = 0;
  let discardedTabs = 0;

  const entries = [];
  const byCanonicalKey = new Map();

  for (const tab of tabs) {
    if (!tab || !Number.isInteger(tab.id) || tab.id < 0) {
      continue;
    }
    const active = Boolean(tab.active);
    const pinned = Boolean(tab.pinned);
    const audible = Boolean(tab.audible);
    const discarded = Boolean(tab.discarded);
    const autoDiscardable = tab.autoDiscardable !== false;
    if (active) activeTabs += 1;
    if (pinned) pinnedTabs += 1;
    if (audible) audibleTabs += 1;
    if (discarded) discardedTabs += 1;

    const rawUrl = tab.url ?? tab.pendingUrl ?? "";
    const sanitized = sanitizeTabUrl(rawUrl);
    const localDedupKey = buildLocalDedupKey(rawUrl, sanitized);
    const lastActiveMs = resolveLastActiveMs(tab, lastActiveMap);
    const entry = {
      id: tab.id,
      active,
      pinned,
      audible,
      discarded,
      autoDiscardable,
      lastActiveMs,
      sanitized,
      isDuplicateCandidate: false,
      isInactiveCandidate: false,
    };
    entries.push(entry);

    if (sanitized.isWebUrl && localDedupKey) {
      let group = byCanonicalKey.get(localDedupKey);
      if (!group) {
        group = [];
        byCanonicalKey.set(localDedupKey, group);
      }
      group.push(entry);
    }
  }

  const duplicateTabIds = [];
  let skippedProtectedDuplicateCount = 0;

  for (const group of byCanonicalKey.values()) {
    if (group.length <= 1) continue;
    group.sort(compareKeepPriority);
    for (let i = 1; i < group.length; i += 1) {
      const candidate = group[i];
      if (isProtectedEntry(candidate)) {
        skippedProtectedDuplicateCount += 1;
      } else {
        candidate.isDuplicateCandidate = true;
        duplicateTabIds.push(candidate.id);
      }
    }
  }

  const inactiveTabIds = [];
  let skippedProtectedInactiveCount = 0;

  for (const entry of entries) {
    if (entry.discarded) continue;
    const idleMs = entry.lastActiveMs > 0 ? Math.max(0, nowMs - entry.lastActiveMs) : 0;
    if (idleMs < minIdleMs) continue;

    if (isProtectedEntry(entry) || !entry.autoDiscardable) {
      skippedProtectedInactiveCount += 1;
    } else {
      entry.isInactiveCandidate = true;
      inactiveTabIds.push(entry.id);
    }
  }

  const domainBuckets = new Map();
  for (const entry of entries) {
    if (!entry.sanitized.isWebUrl || !entry.sanitized.domain) continue;
    const domain = entry.sanitized.domain;
    let bucket = domainBuckets.get(domain);
    if (!bucket) {
      bucket = {
        domain,
        tabCount: 0,
        duplicateCount: 0,
        inactiveCount: 0,
        closableCount: 0,
        closableTabIds: [],
        protectedTabCount: 0,
      };
      domainBuckets.set(domain, bucket);
    }
    bucket.tabCount += 1;
    if (entry.isDuplicateCandidate) bucket.duplicateCount += 1;
    if (entry.isInactiveCandidate) bucket.inactiveCount += 1;
    if (isProtectedEntry(entry)) {
      bucket.protectedTabCount += 1;
    } else {
      bucket.closableCount += 1;
      bucket.closableTabIds.push(entry.id);
    }
  }

  const domains = Array.from(domainBuckets.values()).sort((a, b) => {
    if (b.tabCount !== a.tabCount) return b.tabCount - a.tabCount;
    return a.domain.localeCompare(b.domain);
  });

  return {
    summary: {
      totalTabs: entries.length,
      activeTabs,
      pinnedTabs,
      audibleTabs,
      discardedTabs,
      duplicateTabCount: duplicateTabIds.length,
      inactiveTabCount: inactiveTabIds.length,
    },
    duplicateTabIds,
    inactiveTabIds,
    skippedProtectedDuplicateCount,
    skippedProtectedInactiveCount,
    domains,
  };
}

/**
 * Select exact tab IDs and protected-skip counts for a supported Browser Care action.
 *
 * @param {Array<object>} rawTabs
 * @param {{ action: string, minIdleMinutes?: number, domain?: string }} command
 * @param {{ nowMs?: number, lastActiveByTabId?: Record<string, number> | Map<number, number> }} [options]
 */
export function selectTabsForAction(rawTabs, command, options = {}) {
  const analysis = analyzeTabs(rawTabs, {
    nowMs: options.nowMs,
    minIdleMinutes: command.minIdleMinutes ?? options.minIdleMinutes ?? DEFAULT_MIN_IDLE_MINUTES,
    lastActiveByTabId: options.lastActiveByTabId,
  });

  switch (command.action) {
    case "close_duplicates":
      return {
        targetTabIds: analysis.duplicateTabIds,
        skippedProtectedCount: analysis.skippedProtectedDuplicateCount,
      };
    case "discard_inactive":
      return {
        targetTabIds: analysis.inactiveTabIds,
        skippedProtectedCount: analysis.skippedProtectedInactiveCount,
      };
    case "close_domain_tabs": {
      const targetDomain = normalizeSafeDomain(command.domain);
      if (!targetDomain) {
        return { targetTabIds: [], skippedProtectedCount: 0 };
      }
      const bucket = analysis.domains.find((item) => item.domain === targetDomain);
      if (!bucket) {
        return { targetTabIds: [], skippedProtectedCount: 0 };
      }
      return {
        targetTabIds: bucket.closableTabIds,
        skippedProtectedCount: bucket.protectedTabCount,
      };
    }
    default:
      return { targetTabIds: [], skippedProtectedCount: 0 };
  }
}
