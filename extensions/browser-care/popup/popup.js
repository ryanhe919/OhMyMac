/**
 * OhMyMac Browser Care — Popup UI Controller (Strict CSP & DOM-safe rendering).
 */

const bridgeStatusBtn = document.getElementById("bridgeStatusBtn");
const metricTotal = document.getElementById("metricTotal");
const metricDuplicates = document.getElementById("metricDuplicates");
const metricInactive = document.getElementById("metricInactive");
const metricDiscarded = document.getElementById("metricDiscarded");
const closeDuplicatesBtn = document.getElementById("closeDuplicatesBtn");
const sleepInactiveBtn = document.getElementById("sleepInactiveBtn");
const feedbackBanner = document.getElementById("feedbackBanner");
const domainCountBadge = document.getElementById("domainCountBadge");
const domainList = document.getElementById("domainList");
const idleButtons = Array.from(document.querySelectorAll(".idle-btn"));

let currentIdleMinutes = 30;
let lastState = null;
let isBusy = false;

/**
 * Display a temporary status notice in the popup banner.
 */
function showFeedback(text) {
  feedbackBanner.textContent = text;
  feedbackBanner.classList.remove("hidden");
}

/**
 * Update only the Desktop Bridge status pill cleanly without re-rendering the entire domain list.
 */
function renderBridgeStatus(nativeConnected, nativeLastError) {
  const online = Boolean(nativeConnected);
  bridgeStatusBtn.classList.toggle("online", online);
  bridgeStatusBtn.classList.toggle("offline", !online);
  bridgeStatusBtn.textContent = online ? "Desktop Connected" : "Desktop Offline";
  bridgeStatusBtn.title = online
    ? "Connected to OhMyMac Native Messaging Host"
    : nativeLastError || "Click to reconnect to OhMyMac Native Messaging Host";
}

/**
 * Render the popup metrics, bridge badge, and domain list safely via DOM APIs.
 */
function renderState(state) {
  if (!state || !state.analysis) return;
  lastState = state;

  currentIdleMinutes = state.idleMinutes ?? 30;
  for (const btn of idleButtons) {
    const minutes = Number(btn.dataset.minutes);
    btn.classList.toggle("active", minutes === currentIdleMinutes);
  }

  renderBridgeStatus(state.nativeConnected, state.nativeLastError);

  const summary = state.analysis.summary;
  metricTotal.textContent = String(summary.totalTabs ?? 0);
  metricDuplicates.textContent = String(summary.duplicateTabCount ?? 0);
  metricInactive.textContent = String(summary.inactiveTabCount ?? 0);
  metricDiscarded.textContent = String(summary.discardedTabs ?? 0);

  closeDuplicatesBtn.disabled = isBusy || (summary.duplicateTabCount ?? 0) === 0;
  sleepInactiveBtn.disabled = isBusy || (summary.inactiveTabCount ?? 0) === 0;

  const domains = Array.isArray(state.analysis.domains) ? state.analysis.domains : [];
  domainCountBadge.textContent = String(domains.length);
  domainList.replaceChildren();

  if (domains.length === 0) {
    const empty = document.createElement("li");
    empty.className = "empty-domains";
    empty.textContent = "No web tabs currently open.";
    domainList.appendChild(empty);
    return;
  }

  for (const item of domains.slice(0, 30)) {
    const row = document.createElement("li");
    row.className = "domain-row";

    const meta = document.createElement("div");
    meta.className = "domain-meta";

    const name = document.createElement("span");
    name.className = "domain-name";
    name.textContent = item.domain;
    name.title = item.domain;

    const sub = document.createElement("span");
    sub.className = "domain-sub";
    const parts = [`${item.tabCount} tabs`];
    if (item.duplicateCount > 0) parts.push(`${item.duplicateCount} dup`);
    if (item.inactiveCount > 0) parts.push(`${item.inactiveCount} idle`);
    sub.textContent = parts.join(" · ");

    meta.append(name, sub);

    const closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "domain-close-btn";
    closeBtn.textContent = `Close (${item.closableCount})`;
    closeBtn.disabled = isBusy || item.closableCount === 0;
    closeBtn.addEventListener("click", () => {
      void runAction("close_domain_tabs", { domain: item.domain });
    });

    row.append(meta, closeBtn);
    domainList.appendChild(row);
  }
}

/**
 * Refresh latest tab telemetry from the MV3 service worker.
 */
async function refreshState() {
  const state = await chrome.runtime.sendMessage({ type: "get_state" });
  renderState(state);
}

/**
 * Dispatch a cleanup action through the MV3 service worker and render its returned snapshot once.
 */
async function runAction(action, extra = {}) {
  if (isBusy) return;
  isBusy = true;
  if (lastState) {
    renderState(lastState);
  } else {
    closeDuplicatesBtn.disabled = true;
    sleepInactiveBtn.disabled = true;
  }
  try {
    const response = await chrome.runtime.sendMessage({
      type: "execute_action",
      action,
      minIdleMinutes: currentIdleMinutes,
      ...extra,
    });
    if (response?.succeeded) {
      showFeedback(response.summary || "Action completed.");
    } else {
      showFeedback(response?.error || "Action could not be completed.");
    }
    if (response?.analysis) {
      lastState = {
        ...(lastState ?? {}),
        browser: response.browser ?? lastState?.browser,
        nativeConnected: response.nativeConnected ?? lastState?.nativeConnected,
        nativeLastError: response.nativeLastError ?? lastState?.nativeLastError,
        idleMinutes: response.idleMinutes ?? currentIdleMinutes,
        analysis: response.analysis,
      };
    } else {
      await refreshState();
    }
  } finally {
    isBusy = false;
    if (lastState) {
      renderState(lastState);
    }
  }
}

closeDuplicatesBtn.addEventListener("click", () => {
  void runAction("close_duplicates");
});

sleepInactiveBtn.addEventListener("click", () => {
  void runAction("discard_inactive");
});

bridgeStatusBtn.addEventListener("click", () => {
  showFeedback("Reconnecting to OhMyMac Desktop Bridge…");
  void chrome.runtime.sendMessage({ type: "reconnect_native" }).then((response) => {
    if (response && typeof response === "object") {
      if (lastState) {
        lastState = {
          ...lastState,
          nativeConnected: Boolean(response.nativeConnected),
          nativeLastError: response.nativeLastError ?? null,
        };
      }
      renderBridgeStatus(response.nativeConnected, response.nativeLastError ?? null);
    }
    void refreshState();
  });
});

chrome.runtime.onMessage.addListener((message) => {
  if (!message || typeof message !== "object") return;
  if (message.type === "native_status_changed") {
    const connected = Boolean(message.nativeConnected);
    const lastError = message.nativeLastError ?? null;
    if (lastState) {
      lastState = {
        ...lastState,
        nativeConnected: connected,
        nativeLastError: lastError,
      };
    }
    renderBridgeStatus(connected, lastError);
  }
});

for (const btn of idleButtons) {
  btn.addEventListener("click", () => {
    const minutes = Number(btn.dataset.minutes);
    void chrome.runtime
      .sendMessage({ type: "set_idle_minutes", idleMinutes: minutes })
      .then((state) => renderState(state));
  });
}

void refreshState();
