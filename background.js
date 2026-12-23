"use strict";

const STORAGE_KEY = "tabReports";
const REDIRECT_KEY = "redirectChains";
const HISTORY_KEY = "detectionHistory";

function isWebUrl(value) {
  try {
    const protocol = new URL(value).protocol;
    return protocol === "http:" || protocol === "https:";
  } catch {
    return false;
  }
}

function updateBadge(tabId, score) {
  const color = score >= 60 ? "#c83e51" : score >= 30 ? "#d28a24" : "#26846f";
  chrome.action.setBadgeBackgroundColor({ tabId, color });
  chrome.action.setBadgeText({ tabId, text: score > 0 ? String(score) : "" });
}

async function saveReport(tabId, report) {
  const stored = await chrome.storage.session.get(STORAGE_KEY);
  const reports = stored[STORAGE_KEY] || {};
  const redirectStorage = await chrome.storage.session.get(REDIRECT_KEY);
  const chain = (redirectStorage[REDIRECT_KEY] || {})[tabId] || [];
  const findings = Array.isArray(report.findings) ? report.findings.slice() : [];
  const distinctHosts = new Set(chain.flatMap((hop) => [hop.from, hop.to]));
  if (!report.trusted && (chain.length >= 3 || distinctHosts.size >= 4) &&
      !findings.some((finding) => finding.title === "Long cross-site redirect chain")) {
    findings.push({
      title: "Long cross-site redirect chain",
      detail: `This page arrived through ${chain.length} cross-site redirects involving ${distinctHosts.size} hosts.`,
      points: 25
    });
  }
  const score = Math.min(100, findings.reduce((total, finding) => total + finding.points, 0));
  const updatedAt = Date.now();
  reports[tabId] = { ...report, findings, score, updatedAt };
  await chrome.storage.session.set({ [STORAGE_KEY]: reports });
  if (score >= 60 && !report.trusted) {
    const storedHistory = await chrome.storage.local.get(HISTORY_KEY);
    const history = Array.isArray(storedHistory[HISTORY_KEY]) ? storedHistory[HISTORY_KEY] : [];
    const reportUrl = report.url || "";
    const titles = findings.map((finding) => finding.title).sort();
    const recent = history[0];
    if (recent && recent.tabId === tabId && recent.url === reportUrl &&
        JSON.stringify(recent.rules) === JSON.stringify(titles) &&
        updatedAt - recent.timestamp < 10000) {
      recent.timestamp = updatedAt;
    } else {
      history.unshift({
        url: reportUrl,
        hostname: report.hostname || "",
        score,
        timestamp: updatedAt,
        tabId,
        rules: titles,
        findings,
        formActions: report.formActions || []
      });
    }
    await chrome.storage.local.set({ [HISTORY_KEY]: history.slice(0, 100) });
  }
  updateBadge(tabId, score);
}

chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.removeAll(() => {
    if (chrome.runtime.lastError) {
      console.error("PhishGuard could not reset the context menu:", chrome.runtime.lastError.message);
      return;
    }
    chrome.contextMenus.create({
      id: "phishguard-inspect-link",
      title: "Inspect link with PhishGuard",
      contexts: ["link"]
    }, () => {
      if (chrome.runtime.lastError) {
        console.error("PhishGuard could not create the link inspection menu:", chrome.runtime.lastError.message);
      }
    });
  });
});

chrome.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== "phishguard-inspect-link" || !info.linkUrl) return;
  const url = chrome.runtime.getURL(`inspect.html?url=${encodeURIComponent(info.linkUrl)}`);
  chrome.tabs.create({ url }, () => {
    if (chrome.runtime.lastError) {
      console.error("PhishGuard could not open link inspection:", chrome.runtime.lastError.message);
    }
  });
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message?.type === "PHISHGUARD_REPORT" && sender.tab?.id !== undefined) {
    saveReport(sender.tab.id, message.report)
      .then(() => sendResponse({ ok: true }))
      .catch((error) => {
        console.error("PhishGuard could not save the page report:", error);
        sendResponse({ ok: false });
      });
    return true;
  }

  if (message?.type === "PHISHGUARD_GET_REPORT" && Number.isInteger(message.tabId)) {
    chrome.storage.session.get([STORAGE_KEY, REDIRECT_KEY])
      .then((stored) => {
        const report = (stored[STORAGE_KEY] || {})[message.tabId] || null;
        const chain = (stored[REDIRECT_KEY] || {})[message.tabId] || [];
        sendResponse({ report, redirects: chain });
      })
      .catch((error) => {
        console.error("PhishGuard could not load the page report:", error);
        sendResponse({ report: null, redirects: [] });
      });
    return true;
  }

  if (message?.type === "PHISHGUARD_GET_HISTORY") {
    chrome.storage.local.get(HISTORY_KEY)
      .then((stored) => sendResponse({ history: stored[HISTORY_KEY] || [] }))
      .catch((error) => {
        console.error("PhishGuard could not load detection history:", error);
        sendResponse({ history: [], error: "Could not load detection history." });
      });
    return true;
  }

  if (message?.type === "PHISHGUARD_CLEAR_HISTORY") {
    chrome.storage.local.remove(HISTORY_KEY)
      .then(() => sendResponse({ ok: true }))
      .catch((error) => {
        console.error("PhishGuard could not clear detection history:", error);
        sendResponse({ ok: false, error: "Could not clear detection history." });
      });
    return true;
  }
});

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return;
  chrome.storage.session.get(REDIRECT_KEY).then((stored) => {
    const chains = stored[REDIRECT_KEY] || {};
    chains[details.tabId] = [];
    return chrome.storage.session.set({ [REDIRECT_KEY]: chains });
  }).catch((error) => console.error("PhishGuard could not initialize redirect tracking:", error));
});

chrome.webNavigation.onBeforeRedirect.addListener((details) => {
  if (details.frameId !== 0 || !isWebUrl(details.url) || !isWebUrl(details.redirectUrl)) return;
  try {
    const from = new URL(details.url);
    const to = new URL(details.redirectUrl);
    if (from.origin !== to.origin) {
      chrome.storage.session.get(REDIRECT_KEY).then((stored) => {
        const chains = stored[REDIRECT_KEY] || {};
        const chain = chains[details.tabId] || [];
        chain.push({ from: from.hostname, to: to.hostname, time: Date.now() });
        if (chain.length > 10) chain.shift();
        chains[details.tabId] = chain;
        return chrome.storage.session.set({ [REDIRECT_KEY]: chains });
      }).catch((error) => console.error("PhishGuard could not save a redirect:", error));
    }
  } catch (error) {
    console.warn("PhishGuard could not inspect a redirect:", error);
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  chrome.storage.session.get([STORAGE_KEY, REDIRECT_KEY]).then((stored) => {
    const chain = (stored[REDIRECT_KEY] || {})[details.tabId] || [];
    const distinctHosts = new Set(chain.flatMap((hop) => [hop.from, hop.to]));
    if (chain.length < 3 && distinctHosts.size < 4) return;
    const reports = stored[STORAGE_KEY] || {};
    const report = reports[details.tabId] || { hostname: new URL(details.url).hostname, findings: [], score: 0 };
    return saveReport(details.tabId, report);
  }).catch((error) => console.error("PhishGuard could not save redirect findings:", error));
});

chrome.tabs.onRemoved.addListener((tabId) => {
  chrome.storage.session.get([STORAGE_KEY, REDIRECT_KEY]).then((stored) => {
    const reports = stored[STORAGE_KEY] || {};
    const chains = stored[REDIRECT_KEY] || {};
    delete reports[tabId];
    delete chains[tabId];
    return chrome.storage.session.set({ [STORAGE_KEY]: reports, [REDIRECT_KEY]: chains });
  }).catch((error) => console.error("PhishGuard could not clear a closed tab:", error));
});
