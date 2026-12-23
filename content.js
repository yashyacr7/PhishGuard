"use strict";

(() => {
  const detector = globalThis.PhishGuardDetector;
  if (!detector) return;
  const TRUSTED_HOSTS_KEY = "trustedHosts";
  let lastReport = "";
  let scanTimer;
  let latestReport = null;
  let passwordAccessAllowed = false;

  async function scan() {
    const detectedReport = detector.inspectPage(document, location.href);
    const stored = await chrome.storage.local.get(TRUSTED_HOSTS_KEY);
    const trustedHosts = Array.isArray(stored[TRUSTED_HOSTS_KEY]) ? stored[TRUSTED_HOSTS_KEY] : [];
    const trusted = trustedHosts.includes(detectedReport.hostname);
    const report = trusted
      ? { ...detectedReport, findings: [], score: 0, trusted: true }
      : { ...detectedReport, trusted: false };
    latestReport = report;
    const serialized = JSON.stringify({ ...report, scannedAt: undefined });
    if (serialized !== lastReport) {
      lastReport = serialized;
      chrome.runtime.sendMessage({ type: "PHISHGUARD_REPORT", report }, () => {
        if (chrome.runtime.lastError) {
          // The extension may have been reloaded while this tab was open.
        }
      });
    }
    if (report.score >= 60) {
      showWarning(report);
    } else {
      document.getElementById("phishguard-warning")?.remove();
    }
    return report;
  }

  function containsRelevantElement(node) {
    if (node.nodeType !== Node.ELEMENT_NODE) return false;
    return node.matches("form, input, script, h1, h2, link[rel~='icon'], [style]") ||
      Boolean(node.querySelector("form, input, script, h1, h2, link[rel~='icon'], [style]"));
  }

  const observer = new MutationObserver((mutations) => {
    const relevant = mutations.some((mutation) =>
      (mutation.type === "attributes" && mutation.target.matches("form, input, link[rel~='icon'], [style]")) ||
      (mutation.type === "characterData" &&
        mutation.target.parentElement?.closest("title, h1, h2, script:not([src])")) ||
      Array.from(mutation.addedNodes).some(containsRelevantElement)
    );
    if (!relevant) return;
    clearTimeout(scanTimer);
    scanTimer = setTimeout(() => {
      scan().catch((error) => console.error("PhishGuard could not rescan the page:", error));
    }, 400);
  });

  function showWarning(report) {
    if (document.getElementById("phishguard-warning")) return;
    const host = document.createElement("div");
    host.id = "phishguard-warning";
    host.style.cssText = "all:initial;position:fixed;inset:12px 12px auto auto;z-index:2147483647;font-family:system-ui,-apple-system,'Segoe UI',sans-serif;";
    const shadow = host.attachShadow({ mode: "closed" });
    const banner = document.createElement("section");
    banner.setAttribute("role", "alert");
    banner.style.cssText = "box-sizing:border-box;width:min(380px,calc(100vw - 24px));padding:16px 18px;background:#171923;color:#f7f7fb;border:1px solid #ef6675;border-radius:14px;box-shadow:0 12px 38px #0006;font:14px/1.5 system-ui,-apple-system,'Segoe UI',sans-serif;";
    const title = document.createElement("strong");
    title.textContent = "PhishGuard detected a high-risk page";
    title.style.cssText = "display:block;font-size:15px;margin-bottom:5px;";
    const description = document.createElement("p");
    description.textContent = `${report.hostname} — review the warning before entering information.`;
    description.style.cssText = "margin:0 0 12px;color:#d0d2df;overflow-wrap:anywhere;";
    const dismiss = document.createElement("button");
    dismiss.type = "button";
    dismiss.textContent = "Dismiss";
    dismiss.style.cssText = "padding:7px 12px;border:0;border-radius:7px;background:#f1a4ac;color:#241318;font:600 13px system-ui;cursor:pointer;";
    dismiss.addEventListener("click", () => host.remove());
    banner.append(title, description, dismiss);
    shadow.append(banner);
    document.documentElement.append(host);
  }

  scan().catch((error) => console.error("PhishGuard could not scan the page:", error));

  document.addEventListener("focusin", (event) => {
    const input = event.target;
    if (!input || input.type !== "password" || passwordAccessAllowed ||
        !latestReport || latestReport.trusted || latestReport.score < 60) return;
    input.blur();
    if (window.confirm("PhishGuard marked this page high risk. Continue to the password field?")) {
      passwordAccessAllowed = true;
      input.focus();
    }
  }, true);

  chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message?.type !== "PHISHGUARD_SCAN_NOW") return;
    scan()
      .then((report) => sendResponse({ report }))
      .catch((error) => {
        console.error("PhishGuard could not complete the requested scan:", error);
        sendResponse({ error: "The page scan failed." });
      });
    return true;
  });

  observer.observe(document.documentElement, {
    subtree: true,
    childList: true,
    characterData: true,
    attributes: true,
    attributeFilter: ["action", "autocomplete", "href", "name", "placeholder", "rel", "style", "type"]
  });
})();
