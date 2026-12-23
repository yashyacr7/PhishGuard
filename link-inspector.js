"use strict";

const query = new URLSearchParams(location.search);
const target = query.get("url") || "";
const destination = document.getElementById("destination");
const hostnameElement = document.getElementById("hostname");
const scoreElement = document.getElementById("score");
const findingsElement = document.getElementById("findings");
const redirectsElement = document.getElementById("redirects");

function makeElement(tag, className, text) {
  const element = document.createElement(tag);
  element.className = className;
  element.textContent = text;
  return element;
}

destination.textContent = target || "No destination was provided.";

let hostname = "";
try {
  hostname = new URL(target).hostname;
} catch {
  hostnameElement.textContent = "This is not a valid absolute URL.";
}

if (hostname) {
  hostnameElement.textContent = hostname;
  const report = globalThis.PhishGuardDetector.inspectUrl(target);
  scoreElement.textContent = `Risk score: ${report.score}/100`;
  if (report.findings.length === 0) {
    findingsElement.append(makeElement("div", "empty", "No URL-based signals were detected."));
  } else {
    for (const finding of report.findings) {
      const card = makeElement("article", "finding", "");
      const title = makeElement("p", "finding-title", finding.title);
      title.append(makeElement("span", "points", `+${finding.points}`));
      card.append(title, makeElement("p", "finding-detail", finding.detail));
      findingsElement.append(card);
    }
  }

  const redirects = globalThis.PhishGuardDetector.getRedirectTargets(target);
  if (redirects.length === 0) {
    redirectsElement.append(makeElement("div", "empty", "No nested redirect destination found."));
  } else {
    for (const redirect of redirects) {
      redirectsElement.append(makeElement("div", "redirect", redirect));
    }
  }
} else {
  scoreElement.textContent = "";
  findingsElement.append(makeElement("div", "empty", "Cannot analyze this link as a web URL."));
  redirectsElement.append(makeElement("div", "empty", "No redirect destinations were analyzed."));
}
