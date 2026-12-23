"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const detector = require("../detector.js");

function makeDocument({ forms = [], inputs = [], title = "", headings = [], favicons = [], scripts = [], overlays = [] } = {}) {
  return {
    title,
    documentElement: {},
    defaultView: {
      getComputedStyle: (element) => element.computedStyle || { display: "block", visibility: "visible", opacity: "1" }
    },
    querySelectorAll(selector) {
      if (selector === "form") return forms;
      if (selector === "input") return inputs;
      if (selector === "h1, h2") return headings;
      if (selector === 'link[rel~="icon"]') return favicons;
      if (selector === "script:not([src])") return scripts;
      if (selector === "[style]") return overlays;
      return [];
    }
  };
}

function passwordForm(action = "/session") {
  return {
    getAttribute: () => action,
    querySelectorAll: () => [{ type: "password", name: "password", autocomplete: "", placeholder: "" }]
  };
}

test("flags a typo-squatted brand domain", () => {
  const report = detector.inspectUrl("https://paypa1.example/login");
  assert.ok(report.findings.some((finding) => finding.title.includes("lookalike domain")));
  assert.ok(report.score >= 30);
});

test("does not mistake a brand subdomain for a lookalike", () => {
  const report = detector.inspectUrl("https://mail.google.com/");
  assert.equal(report.findings.some((finding) => finding.title.includes("lookalike domain")), false);
});

test("detects an external redirect destination", () => {
  const report = detector.inspectUrl("https://example.test/continue?next=https%3A%2F%2Fother.test%2F");
  assert.ok(report.findings.some((finding) => finding.title === "External redirect parameter"));
});

test("flags an unencrypted password form", () => {
  const form = {
    getAttribute: () => "/session",
    querySelectorAll: () => [{ type: "password", name: "password", autocomplete: "", placeholder: "" }]
  };
  const document = { querySelectorAll: () => [form] };
  const report = detector.inspectPage(document, "http://example.test/login");
  assert.ok(report.findings.some((finding) => finding.title === "Credentials on an unencrypted page"));
  assert.ok(report.score >= 30);
});

test("flags a password form that submits to another origin", () => {
  const form = {
    getAttribute: () => "https://collector.test/submit",
    querySelectorAll: () => [{ type: "password", name: "password", autocomplete: "", placeholder: "" }]
  };
  const document = { querySelectorAll: () => [form] };
  const report = detector.inspectPage(document, "https://example.test/login");
  assert.ok(report.findings.some((finding) => finding.title === "Password sent to another website"));
});

test("flags a password form hosted on a Cloudflare Quick Tunnel", () => {
  const form = {
    getAttribute: () => "/session",
    querySelectorAll: () => [{ type: "password", name: "password", autocomplete: "", placeholder: "" }]
  };
  const document = { querySelectorAll: () => [form] };
  const report = detector.inspectPage(document, "https://random-words.trycloudflare.com/login");
  assert.ok(report.findings.some((finding) => finding.title === "Password form on a Cloudflare Quick Tunnel"));
  assert.ok(report.score >= 30);
});

test("does not flag an ordinary HTTPS password form solely for collecting credentials", () => {
  const document = makeDocument({ forms: [passwordForm()] });
  const report = detector.inspectPage(document, "https://example.test/login");
  assert.equal(report.findings.length, 0);
});

test("decodes a punycode label containing a common brand homoglyph", () => {
  assert.equal(detector.decodePunycodeLabel("xn--pple-43d"), "аpple");
});

test("flags brand sign-in text on an unrelated free-hosting hostname", () => {
  const document = makeDocument({
    title: "Sign in to PayPal",
    forms: [passwordForm()]
  });
  const report = detector.inspectPage(document, "https://account.pages.dev/login");
  assert.ok(report.findings.some((finding) => finding.title.includes("Brand identity does not match domain")));
  assert.ok(report.findings.some((finding) => finding.title === "Password form on a free-hosting platform"));
});

test("flags credential forms on supported public hosting suffixes", () => {
  for (const host of ["service.ngrok-free.app", "service.vercel.app", "service.netlify.app", "service.github.io", "service.firebaseapp.com"]) {
    const report = detector.inspectPage(
      makeDocument({ forms: [passwordForm()] }),
      `https://${host}/login`
    );
    assert.ok(
      report.findings.some((finding) => finding.title === "Password form on a free-hosting platform"),
      `${host} should be identified`
    );
  }
});

test("flags a brand favicon mismatch when the page contains a credential form", () => {
  const document = makeDocument({
    forms: [passwordForm()],
    favicons: [{ href: "https://paypal.com/favicon.ico" }]
  });
  const report = detector.inspectPage(document, "https://unrelated.example/login");
  assert.ok(report.findings.some((finding) => finding.title.includes("Brand identity does not match domain")));
});

test("flags a brand title mismatch even without a credential form", () => {
  const document = makeDocument({ title: "Google" });
  const report = detector.inspectPage(document, "https://unrelated.example/");
  assert.ok(report.findings.some((finding) => finding.title === "Brand identity does not match domain (Google)"));
});

test("flags concealed credential inputs", () => {
  const input = {
    type: "email",
    name: "email",
    computedStyle: { display: "none", visibility: "visible", opacity: "1" },
    parentElement: null
  };
  const document = makeDocument({ inputs: [input] });
  const report = detector.inspectPage(document, "https://example.test/");
  assert.ok(report.findings.some((finding) => finding.title === "Hidden credential input"));
});

test("flags inline scripts with multiple obfuscation indicators", () => {
  const script = {
    textContent: `eval(atob("encoded-payload")); String.fromCharCode(65,66,67); ${"x".repeat(150)}`
  };
  const document = makeDocument({ scripts: [script] });
  const report = detector.inspectPage(document, "https://example.test/");
  assert.ok(report.findings.some((finding) => finding.title === "Potentially obfuscated inline script"));
});

test("flags a large transparent click-intercepting overlay", () => {
  const overlay = {
    style: {},
    getComputedStyle: undefined,
    getBoundingClientRect: () => ({ width: 400, height: 300 })
  };
  const document = makeDocument({
    overlays: [overlay],
    forms: [],
    inputs: []
  });
  document.defaultView.getComputedStyle = () => ({
    opacity: "0",
    position: "fixed",
    pointerEvents: "auto"
  });
  const report = detector.inspectPage(document, "https://example.test/");
  assert.ok(report.findings.some((finding) => finding.title === "Transparent overlay may obscure page content"));
});

test("suppresses login wording on a trusted OAuth provider hostname", () => {
  const report = detector.inspectUrl("https://login.microsoftonline.com/");
  assert.equal(report.findings.some((finding) => finding.title === "Sensitive-action wording in hostname"), false);
});

test("does not flag a redirect parameter on a safelisted OAuth provider", () => {
  const report = detector.inspectUrl(
    "https://accounts.google.com/continue?redirect_uri=https%3A%2F%2Fapp.example%2Fcallback"
  );
  assert.equal(report.findings.some((finding) => finding.title === "External redirect parameter"), false);
});

test("locally extracts nested redirect parameter destinations", () => {
  const target = "https://example.test/?next=" + encodeURIComponent(
    "https://redirector.test/?url=" + encodeURIComponent("https://destination.test/login")
  );
  assert.deepEqual(detector.getRedirectTargets(target), [
    "https://redirector.test/?url=https%3A%2F%2Fdestination.test%2Flogin",
    "https://destination.test/login"
  ]);
});
