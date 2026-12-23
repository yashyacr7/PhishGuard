"use strict";

const historyElement = document.getElementById("history");
const statusElement = document.getElementById("status");

function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  element.className = className;
  element.textContent = text;
  return element;
}

function renderHistory(entries) {
  historyElement.replaceChildren();
  if (entries.length === 0) {
    historyElement.append(makeElement("div", "empty", "No high-risk detections have been recorded."));
    return;
  }
  for (const entry of entries) {
    const record = makeElement("article", "card", "");
    const heading = makeElement("div", "record-heading", "");
    heading.append(
      makeElement("h2", "", `${entry.hostname || "Unknown site"} · ${entry.score}/100`),
      makeElement("span", "record-time", new Date(entry.timestamp).toLocaleString())
    );
    record.append(heading, makeElement("p", "record-url", entry.url || "URL unavailable"));
    for (const finding of entry.findings || []) {
      const rule = makeElement("div", "record-rule", "");
      const title = makeElement("strong", "", finding.title);
      title.append(makeElement("span", "", `+${finding.points}`));
      rule.append(title, makeElement("p", "", finding.detail));
      record.append(rule);
    }
    if (Array.isArray(entry.formActions) && entry.formActions.length > 0) {
      record.append(makeElement("p", "muted", `Form actions: ${entry.formActions.join(", ")}`));
    }
    historyElement.append(record);
  }
}

function loadHistory() {
  chrome.runtime.sendMessage({ type: "PHISHGUARD_GET_HISTORY" }, (response) => {
    if (chrome.runtime.lastError || response?.error) {
      console.error("PhishGuard could not load detection history:", chrome.runtime.lastError?.message || response?.error);
      statusElement.textContent = "Could not load detection history.";
      return;
    }
    const entries = Array.isArray(response?.history) ? response.history : [];
    statusElement.textContent = `${entries.length} of 100 stored detections`;
    renderHistory(entries);
  });
}

document.getElementById("clear-history").addEventListener("click", () => {
  if (!window.confirm("Clear all locally saved high-risk detections?")) return;
  chrome.runtime.sendMessage({ type: "PHISHGUARD_CLEAR_HISTORY" }, (response) => {
    if (chrome.runtime.lastError || !response?.ok) {
      console.error("PhishGuard could not clear detection history:", chrome.runtime.lastError?.message || response?.error);
      statusElement.textContent = "Could not clear detection history.";
      return;
    }
    statusElement.textContent = "Local detection history cleared.";
    renderHistory([]);
  });
});

loadHistory();
