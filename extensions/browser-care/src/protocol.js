/**
 * OhMyMac Browser Care — Native Messaging Wire Protocol Helpers, Handshake Backoff & Validators.
 */

import {
  DEFAULT_MIN_IDLE_MINUTES,
  MAX_IDLE_MINUTES_BOUND,
  MIN_IDLE_MINUTES_BOUND,
  normalizeSafeDomain,
} from "./tab_analyzer.js";

export const NATIVE_HOST_NAME = "com.ohmymac.browser_care";
export const MAX_NATIVE_PAYLOAD_BYTES = 262144;
export const MAX_TELEMETRY_TABS = 2000;
export const MAX_TELEMETRY_DOMAINS = 500;
export const INITIAL_RECONNECT_DELAY_MS = 1_000;
export const MAX_RECONNECT_DELAY_MS = 30_000;
export const ALLOWED_BROWSERS = new Set(["chrome", "arc", "edge", "brave"]);
export const ALLOWED_ACTIONS = new Set([
  "close_duplicates",
  "discard_inactive",
  "close_domain_tabs",
  "ping",
]);

const REQUEST_ID_REGEX = /^[A-Za-z0-9._:-]{1,128}$/;
const TEXT_ENCODER = new TextEncoder();

/**
 * Measure exact UTF-8 byte length of a string.
 *
 * @param {string} value
 * @returns {number}
 */
export function utf8ByteLength(value) {
  return TEXT_ENCODER.encode(value).byteLength;
}

/**
 * Validate and normalize a domain string for domain-scoped cleanup actions.
 *
 * @param {unknown} rawDomain
 * @returns {string | null}
 */
export function validateSafeDomain(rawDomain) {
  return normalizeSafeDomain(rawDomain);
}

/**
 * Detect Chromium browser family from userAgent / navigator metadata.
 * Note: The native host process performs authoritative macOS parent-bundle detection
 * for Arc and Brave where browser User-Agent strings intentionally mimic Chrome.
 *
 * @param {string} [userAgent]
 * @param {boolean} [isBrave]
 * @returns {"chrome" | "arc" | "edge" | "brave"}
 */
export function detectChromiumBrowser(userAgent = "", isBrave = false) {
  if (isBrave) return "brave";
  const ua = String(userAgent).toLowerCase();
  if (ua.includes("edg/")) return "edge";
  if (ua.includes("brave")) return "brave";
  if (ua.includes("arc/")) return "arc";
  return "chrome";
}

/**
 * Create a pure state machine managing Native Messaging handshake verification and
 * exponential reconnect backoff (only resetting backoff after a valid `pong` frame).
 *
 * @param {{ initialDelayMs?: number, maxDelayMs?: number }} [options]
 */
export function createNativeReconnectState(options = {}) {
  const initialDelayMs = options.initialDelayMs ?? INITIAL_RECONNECT_DELAY_MS;
  const maxDelayMs = options.maxDelayMs ?? MAX_RECONNECT_DELAY_MS;
  let connected = false;
  let delayMs = initialDelayMs;
  let lastError = null;
  let pendingHandshakeId = null;

  return {
    beginConnect(handshakeId) {
      connected = false;
      pendingHandshakeId = handshakeId;
    },
    confirmPong(receivedRequestId) {
      if (
        pendingHandshakeId !== null &&
        receivedRequestId !== undefined &&
        receivedRequestId !== null &&
        receivedRequestId !== pendingHandshakeId
      ) {
        return false;
      }
      connected = true;
      lastError = null;
      delayMs = initialDelayMs;
      pendingHandshakeId = null;
      return true;
    },
    recordDisconnect(errorMessage) {
      connected = false;
      pendingHandshakeId = null;
      lastError = errorMessage || "Native host disconnected";
      const scheduledDelay = delayMs;
      delayMs = Math.min(delayMs * 2, maxDelayMs);
      return scheduledDelay;
    },
    resetForManualReconnect() {
      connected = false;
      pendingHandshakeId = null;
      delayMs = initialDelayMs;
    },
    snapshot() {
      return {
        connected,
        nextDelayMs: delayMs,
        lastError,
        pendingHandshakeId,
      };
    },
  };
}

/**
 * Clamp a numeric tab counter into a safe non-negative integer bounded by `maxBound`.
 *
 * @param {unknown} rawValue
 * @param {number} [maxBound]
 * @returns {number}
 */
function clampTabCount(rawValue, maxBound = MAX_TELEMETRY_TABS) {
  const numeric = Number(rawValue ?? 0);
  if (!Number.isFinite(numeric) || numeric <= 0) return 0;
  return Math.min(Math.floor(numeric), Math.max(0, maxBound));
}

/**
 * Build a strictly privacy-scrubbed, size-bounded `telemetry_snapshot` payload.
 * Never includes raw URLs, query parameters, fragments, cookies, or page titles.
 *
 * @param {string} browser
 * @param {ReturnType<import("./tab_analyzer.js").analyzeTabs>} analysis
 * @param {number} [updatedEpochSecs]
 */
export function buildTelemetryMessage(
  browser,
  analysis,
  updatedEpochSecs = Math.floor(Date.now() / 1000)
) {
  const safeBrowser = ALLOWED_BROWSERS.has(browser) ? browser : "chrome";
  const summary = analysis?.summary ?? {};
  const rawDomains = Array.isArray(analysis?.domains) ? analysis.domains : [];
  const totalTabs = clampTabCount(summary.totalTabs, MAX_TELEMETRY_TABS);

  const sanitizedDomains = [];
  for (const item of rawDomains) {
    if (sanitizedDomains.length >= MAX_TELEMETRY_DOMAINS) break;
    const safeDomain = validateSafeDomain(item?.domain);
    if (!safeDomain) continue;
    const tabCount = clampTabCount(item.tabCount, totalTabs);
    sanitizedDomains.push({
      domain: safeDomain,
      tab_count: tabCount,
      duplicate_count: clampTabCount(item.duplicateCount, tabCount),
      inactive_count: clampTabCount(item.inactiveCount, tabCount),
      closable_count: clampTabCount(item.closableCount, tabCount),
    });
  }

  const payload = {
    type: "telemetry_snapshot",
    browser: safeBrowser,
    updated_epoch_secs: Math.floor(Number(updatedEpochSecs)),
    total_tabs: totalTabs,
    active_tabs: clampTabCount(summary.activeTabs, totalTabs),
    pinned_tabs: clampTabCount(summary.pinnedTabs, totalTabs),
    audible_tabs: clampTabCount(summary.audibleTabs, totalTabs),
    discarded_tabs: clampTabCount(summary.discardedTabs, totalTabs),
    duplicate_tabs: clampTabCount(summary.duplicateTabCount, totalTabs),
    inactive_tabs: clampTabCount(summary.inactiveTabCount, totalTabs),
    domains: sanitizedDomains,
  };

  while (
    payload.domains.length > 0 &&
    utf8ByteLength(JSON.stringify(payload)) > MAX_NATIVE_PAYLOAD_BYTES
  ) {
    payload.domains.pop();
  }

  if (utf8ByteLength(JSON.stringify(payload)) > MAX_NATIVE_PAYLOAD_BYTES) {
    throw new Error("Telemetry payload exceeds MAX_NATIVE_PAYLOAD_BYTES");
  }

  return payload;
}

/**
 * Validate an incoming Native Messaging action command from the desktop host.
 * Enforces payload byte size limit, opcode allowlist, and strict argument bounds.
 *
 * @param {unknown} message
 * @returns {{ valid: true, command: { requestId: string, action: string, minIdleMinutes: number, domain: string | null } } | { valid: false, error: string, requestId: string | null }}
 */
export function validateIncomingAction(message) {
  if (!message || typeof message !== "object" || Array.isArray(message)) {
    return { valid: false, error: "Incoming command must be a JSON object", requestId: null };
  }

  const rawReqId =
    typeof message.request_id === "string" && REQUEST_ID_REGEX.test(message.request_id)
      ? message.request_id
      : null;

  let encoded;
  try {
    encoded = JSON.stringify(message);
  } catch {
    return { valid: false, error: "Incoming command is not serializable JSON", requestId: rawReqId };
  }
  if (utf8ByteLength(encoded) > MAX_NATIVE_PAYLOAD_BYTES) {
    return {
      valid: false,
      error: "Incoming command exceeds 256 KiB payload limit",
      requestId: rawReqId,
    };
  }

  const msgType = message.type;
  if (msgType === "ping") {
    const reqId = typeof message.request_id === "string" ? message.request_id : "ping";
    if (!REQUEST_ID_REGEX.test(reqId)) {
      return { valid: false, error: "Invalid request_id format", requestId: null };
    }
    return {
      valid: true,
      command: {
        requestId: reqId,
        action: "ping",
        minIdleMinutes: DEFAULT_MIN_IDLE_MINUTES,
        domain: null,
      },
    };
  }

  if (msgType !== "execute_action") {
    return {
      valid: false,
      error: `Unsupported message type: ${String(msgType)}`,
      requestId: rawReqId,
    };
  }

  if (!rawReqId) {
    return { valid: false, error: "Missing or invalid request_id", requestId: null };
  }

  const action = message.action;
  if (typeof action !== "string" || !ALLOWED_ACTIONS.has(action)) {
    return {
      valid: false,
      error: `Unknown action opcode: ${String(action)}`,
      requestId: rawReqId,
    };
  }

  let minIdleMinutes = DEFAULT_MIN_IDLE_MINUTES;
  if (message.min_idle_minutes !== undefined && message.min_idle_minutes !== null) {
    const parsed = Number(message.min_idle_minutes);
    if (
      !Number.isInteger(parsed) ||
      parsed < MIN_IDLE_MINUTES_BOUND ||
      parsed > MAX_IDLE_MINUTES_BOUND
    ) {
      return {
        valid: false,
        error: "min_idle_minutes must be an integer between 1 and 10080",
        requestId: rawReqId,
      };
    }
    minIdleMinutes = parsed;
  }

  let domain = null;
  if (action === "close_domain_tabs") {
    domain = validateSafeDomain(message.domain);
    if (!domain) {
      return {
        valid: false,
        error: "close_domain_tabs requires a valid normalized domain",
        requestId: rawReqId,
      };
    }
  }

  return {
    valid: true,
    command: {
      requestId: rawReqId,
      action,
      minIdleMinutes,
      domain,
    },
  };
}

/**
 * Build a size-bounded `action_result` response payload for the Native Messaging host.
 *
 * @param {{
 *   requestId: string,
 *   browser: string,
 *   action: string,
 *   succeeded: boolean,
 *   affectedTabs: number,
 *   skippedProtectedTabs: number,
 *   summary: string,
 *   error?: string | null,
 *   snapshot?: object | null
 * }} params
 */
export function buildActionResultMessage(params) {
  const safeBrowser = ALLOWED_BROWSERS.has(params.browser) ? params.browser : "chrome";
  const payload = {
    type: "action_result",
    request_id: String(params.requestId ?? ""),
    browser: safeBrowser,
    action: String(params.action ?? ""),
    succeeded: Boolean(params.succeeded),
    affected_tabs: Math.max(0, Math.floor(Number(params.affectedTabs ?? 0))),
    skipped_protected_tabs: Math.max(0, Math.floor(Number(params.skippedProtectedTabs ?? 0))),
    summary: String(params.summary ?? "").slice(0, 512),
    error: params.error ? String(params.error).slice(0, 512) : null,
    snapshot: params.snapshot ?? null,
  };

  if (
    payload.snapshot &&
    Array.isArray(payload.snapshot.domains) &&
    utf8ByteLength(JSON.stringify(payload)) > MAX_NATIVE_PAYLOAD_BYTES
  ) {
    const trimmed = { ...payload.snapshot, domains: [...payload.snapshot.domains] };
    while (
      trimmed.domains.length > 0 &&
      utf8ByteLength(JSON.stringify({ ...payload, snapshot: trimmed })) > MAX_NATIVE_PAYLOAD_BYTES
    ) {
      trimmed.domains.pop();
    }
    payload.snapshot = trimmed;
  }

  if (utf8ByteLength(JSON.stringify(payload)) > MAX_NATIVE_PAYLOAD_BYTES) {
    payload.snapshot = null;
  }

  return payload;
}
