"use strict";

const TRUSTED_HOSTS_KEY = "trustedHosts";
const elements = {
  site: document.getElementById("site-name"),
  score: document.getElementById("score"),
  ring: document.getElementById("score-ring"),
  status: document.getElementById("status-message"),
  meter: document.getElementById("meter-fill"),
  findings: document.getElementById("findings"),
  count: document.getElementById("finding-count"),
  redirects: document.getElementById("redirects"),
  redirectCount: document.getElementById("redirect-count"),
  trust: document.getElementById("trust-site"),
  copy: document.getElementById("copy-report"),
  download: document.getElementById("download-report"),
  actionMessage: document.getElementById("action-message"),
  history: document.getElementById("history"),
  clearHistory: document.getElementById("clear-history"),
  viewHistory: document.getElementById("view-history")
};
const state = { tab: null, report: null, redirects: [] };

function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  element.className = className;
  element.textContent = text;
  return element;
}

function renderReport(report, redirects) {
  state.report = report;
  state.redirects = redirects;
  elements.findings.replaceChildren();
  elements.redirects.replaceChildren();

  if (!report) {
    elements.site.textContent = "Scan unavailable";
    elements.score.textContent = "—";
    elements.ring.className = "score-ring";
    elements.meter.className = "";
    elements.meter.style.width = "0";
    elements.status.textContent = "This page could not be scanned. Refresh it and try again.";
    elements.count.textContent = "0";
    elements.findings.append(makeElement("div", "empty", "Only regular HTTP and HTTPS pages can be scanned."));
  } else {
    const score = Math.min(100, Math.max(0, Number(report.score) || 0));
    const level = score >= 60 ? "high" : score >= 30 ? "medium" : "low";
    elements.site.textContent = report.hostname || "Current page";
    elements.score.textContent = String(score);
    elements.ring.className = `score-ring ${level}`;
    elements.meter.className = level;
    elements.meter.style.width = `${score}%`;
    elements.status.textContent = report.trusted
      ? "Trusted site — detections are suppressed for this exact hostname."
      : level === "high"
        ? "High risk — avoid entering passwords or payment details."
        : level === "medium"
          ? "Caution — review the signals below before continuing."
          : "No strong phishing signals detected on this page.";
    const findings = Array.isArray(report.findings) ? report.findings : [];
    elements.count.textContent = String(findings.length);
    if (findings.length === 0) {
      elements.findings.append(makeElement("div", "empty", report.trusted
        ? "This hostname is on your trusted-site allowlist."
        : "No suspicious domain or credential-form signals found."));
    } else {
      for (const finding of findings) {
        const card = makeElement("article", "finding", "");
        const heading = makeElement("div", "finding-heading", "");
        heading.append(
          makeElement("p", "finding-title", finding.title),
          makeElement("span", "finding-points", `+${finding.points}`)
        );
        card.append(heading, makeElement("p", "finding-detail", finding.detail));
        elements.findings.append(card);
      }
    }
  }

  elements.redirectCount.textContent = `${redirects.length} hop${redirects.length === 1 ? "" : "s"}`;
  if (redirects.length === 0) {
    elements.redirects.append(makeElement("div", "empty", "No cross-site redirects observed."));
  } else {
    for (const hop of redirects.slice(-5)) {
      const item = makeElement("div", "redirect-item", "");
      item.append(
        makeElement("span", "", hop.from),
        makeElement("span", "arrow", "→"),
        makeElement("span", "", hop.to)
      );
      elements.redirects.append(item);
    }
  }

  const available = Boolean(report && state.tab);
  elements.trust.disabled = !available;
  elements.trust.textContent = report?.trusted ? "Remove trusted site" : "Trust this site";
  elements.copy.disabled = !available;
  elements.download.disabled = !available;
}

function renderScanError(message) {
  renderReport(null, []);
  elements.status.textContent = message;
}

function requestScan(tab) {
  state.tab = tab;
  if (!/^https?:\/\//i.test(tab.url || "")) {
    renderScanError("Only regular HTTP and HTTPS pages can be scanned.");
    return;
  }
  chrome.tabs.sendMessage(tab.id, { type: "PHISHGUARD_SCAN_NOW" }, (scanResponse) => {
    if (chrome.runtime.lastError) {
      renderScanError("No scanner is running in this tab. Refresh the page, then try again.");
      return;
    }
    const report = scanResponse?.report;
    if (!report) {
      renderScanError(scanResponse?.error || "The page scanner returned no report.");
      return;
    }
    renderReport(report, []);
    chrome.runtime.sendMessage({ type: "PHISHGUARD_GET_REPORT", tabId: tab.id }, (response) => {
      if (chrome.runtime.lastError) {
        console.error("PhishGuard could not load redirect details:", chrome.runtime.lastError.message);
        return;
      }
      const storedReport = response?.report;
      const displayReport = storedReport?.url === report.url &&
        storedReport.updatedAt >= report.scannedAt
        ? storedReport
        : report;
      renderReport(displayReport, Array.isArray(response?.redirects) ? response.redirects : []);
    });
  });
}

function loadHistory() {
  chrome.runtime.sendMessage({ type: "PHISHGUARD_GET_HISTORY" }, (response) => {
    if (chrome.runtime.lastError) {
      console.error("PhishGuard could not load detection history:", chrome.runtime.lastError.message);
      elements.history.replaceChildren(makeElement("div", "empty", "Could not load detection history."));
      return;
    }
    const history = Array.isArray(response?.history) ? response.history : [];
    elements.history.replaceChildren();
    if (history.length === 0) {
      elements.history.append(makeElement("div", "empty", "No high-risk detections recorded."));
      return;
    }
    for (const entry of history.slice(0, 3)) {
      const item = makeElement("div", "history-item", "");
      item.append(
        makeElement("strong", "", `${entry.hostname || "Unknown site"} · ${entry.score}/100`),
        makeElement("span", "", new Date(entry.timestamp).toLocaleString())
      );
      elements.history.append(item);
    }
  });
}

function createIocReport() {
  const report = state.report;
  return {
    schemaVersion: 1,
    pageUrl: report.url || state.tab.url,
    hostname: report.hostname,
    timestamp: new Date(report.scannedAt || Date.now()).toISOString(),
    riskScore: report.score,
    redirectTrail: state.redirects,
    formActionTargets: report.formActions || [],
    triggeredRules: (report.findings || []).map(({ title, detail, points }) => ({ title, detail, points }))
  };
}

elements.trust.addEventListener("click", async () => {
  if (!state.tab || !state.report) return;
  let hostname;
  try {
    hostname = new URL(state.tab.url).hostname.toLowerCase();
  } catch {
    elements.actionMessage.textContent = "Could not determine this site’s hostname.";
    return;
  }
  try {
    const stored = await chrome.storage.local.get(TRUSTED_HOSTS_KEY);
    const hosts = Array.isArray(stored[TRUSTED_HOSTS_KEY]) ? stored[TRUSTED_HOSTS_KEY] : [];
    const trusted = hosts.includes(hostname);
    const updatedHosts = trusted ? hosts.filter((host) => host !== hostname) : [...hosts, hostname];
    await chrome.storage.local.set({ [TRUSTED_HOSTS_KEY]: updatedHosts });
    elements.actionMessage.textContent = trusted
      ? `${hostname} removed from trusted sites.`
      : `${hostname} added to trusted sites.`;
    requestScan(state.tab);
  } catch (error) {
    console.error("PhishGuard could not update trusted sites:", error);
    elements.actionMessage.textContent = "Could not update the trusted-site list.";
  }
});

elements.copy.addEventListener("click", () => {
  if (!state.report) return;
  navigator.clipboard.writeText(JSON.stringify(createIocReport(), null, 2))
    .then(() => {
      elements.actionMessage.textContent = "IOC report copied to the clipboard.";
    })
    .catch((error) => {
      console.error("PhishGuard could not copy the IOC report:", error);
      elements.actionMessage.textContent = "Could not copy the IOC report.";
    });
});

elements.download.addEventListener("click", () => {
  if (!state.report) return;
  const blob = new Blob([JSON.stringify(createIocReport(), null, 2)], { type: "application/json" });
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = objectUrl;
  link.download = `phishguard-ioc-${(state.report.hostname || "page").replace(/[^a-z0-9.-]/gi, "_")}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
  elements.actionMessage.textContent = "IOC report download started.";
});

elements.clearHistory.addEventListener("click", () => {
  if (!window.confirm("Clear all locally saved high-risk detections?")) return;
  chrome.runtime.sendMessage({ type: "PHISHGUARD_CLEAR_HISTORY" }, (response) => {
    if (chrome.runtime.lastError || !response?.ok) {
      console.error("PhishGuard could not clear detection history:", chrome.runtime.lastError?.message || response?.error);
      elements.actionMessage.textContent = "Could not clear detection history.";
      return;
    }
    elements.actionMessage.textContent = "Local detection history cleared.";
    loadHistory();
  });
});

elements.viewHistory.addEventListener("click", () => {
  chrome.tabs.create({ url: chrome.runtime.getURL("history.html") }, () => {
    if (chrome.runtime.lastError) {
      console.error("PhishGuard could not open detection history:", chrome.runtime.lastError.message);
      elements.actionMessage.textContent = "Could not open detection history.";
    }
  });
});

chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
  if (chrome.runtime.lastError) {
    renderScanError(`Could not find the active tab: ${chrome.runtime.lastError.message}`);
    return;
  }
  const tab = tabs[0];
  if (!tab || !Number.isInteger(tab.id)) {
    renderScanError("Could not find the active tab to scan.");
    return;
  }
  requestScan(tab);
});

loadHistory();
