(function (root) {
  "use strict";

  const BRANDS = [
    { name: "Amazon", domains: ["amazon"], hosts: ["amazon.com", "amazon.co.uk", "amazon.ca"] },
    { name: "Apple", domains: ["apple"], hosts: ["apple.com", "appleid.apple.com"] },
    { name: "Bank of America", domains: ["bankofamerica"], hosts: ["bankofamerica.com"] },
    { name: "Facebook", domains: ["facebook"], hosts: ["facebook.com"] },
    { name: "Google", domains: ["google"], hosts: ["google.com", "google.co.uk", "google.ca"] },
    { name: "Instagram", domains: ["instagram"], hosts: ["instagram.com"] },
    { name: "Microsoft", domains: ["microsoft", "live", "outlook"], hosts: ["microsoft.com", "microsoftonline.com", "live.com", "outlook.com"] },
    { name: "Netflix", domains: ["netflix"], hosts: ["netflix.com"] },
    { name: "PayPal", domains: ["paypal"], hosts: ["paypal.com"] },
    { name: "Wells Fargo", domains: ["wellsfargo"], hosts: ["wellsfargo.com"] }
  ];

  const HOSTING_PLATFORMS = [
    { name: "Cloudflare Quick Tunnel", suffix: "trycloudflare.com" },
    { name: "ngrok", suffix: "ngrok-free.app" },
    { name: "Vercel", suffix: "vercel.app" },
    { name: "Netlify", suffix: "netlify.app" },
    { name: "Cloudflare Pages", suffix: "pages.dev" },
    { name: "GitHub Pages", suffix: "github.io" },
    { name: "Firebase Hosting", suffix: "firebaseapp.com" }
  ];
  const SAFE_AUTH_HOSTS = [
    "accounts.google.com",
    "google.com",
    "login.microsoftonline.com",
    "login.live.com",
    "microsoft.com",
    "live.com",
    "appleid.apple.com",
    "apple.com",
    "amazon.com",
    "facebook.com",
    "instagram.com",
    "paypal.com",
    "signin.aws.amazon.com",
    "login.salesforce.com",
    "salesforce.com",
    "github.com",
    "okta.com",
    "auth0.com"
  ];
  const CONFUSABLES = {
    "а": "a", "с": "c", "е": "e", "і": "i", "ј": "j", "о": "o",
    "р": "p", "ѕ": "s", "х": "x", "у": "y", "ӏ": "l", "ԁ": "d",
    "ɑ": "a", "Ь": "b", "ԛ": "q", "α": "a", "β": "b",
    "ε": "e", "ζ": "z", "η": "h", "ι": "i", "κ": "k", "μ": "m",
    "ν": "v", "ο": "o", "ρ": "p", "τ": "t", "υ": "y", "χ": "x"
  };
  const SUSPICIOUS_WORDS = /\b(?:account|confirm|login|secure|signin|support|update|verify|wallet)\b/i;
  const REDIRECT_KEYS = /^(?:continue|dest|destination|next|redirect|redirect_uri|return|returnto|target|url)$/i;

  function decodePunycodeLabel(label) {
    if (!label.startsWith("xn--")) return label;
    const input = label.slice(4);
    if (input.length === 0 || input.length > 59) return null;
    const delimiter = input.lastIndexOf("-");
    const output = delimiter >= 0 ? Array.from(input.slice(0, delimiter)) : [];
    let index = delimiter >= 0 ? delimiter + 1 : 0;
    let n = 128;
    let bias = 72;
    let i = 0;

    function adapt(delta, points, firstTime) {
      delta = firstTime ? Math.floor(delta / 700) : Math.floor(delta / 2);
      delta += Math.floor(delta / points);
      let k = 0;
      while (delta > 455) {
        delta = Math.floor(delta / 35);
        k += 36;
      }
      return k + Math.floor((36 * delta) / (delta + 38));
    }

    function digitValue(character) {
      const code = character.toLowerCase().charCodeAt(0);
      if (code >= 48 && code <= 57) return code - 22;
      if (code >= 97 && code <= 122) return code - 97;
      return -1;
    }

    while (index < input.length) {
      const oldI = i;
      let weight = 1;
      for (let k = 36; ; k += 36) {
        if (index >= input.length) return null;
        const digit = digitValue(input[index]);
        index += 1;
        if (digit < 0) return null;
        i += digit * weight;
        if (!Number.isSafeInteger(i)) return null;
        const threshold = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
        if (digit < threshold) break;
        weight *= 36 - threshold;
        if (!Number.isSafeInteger(weight)) return null;
      }
      const points = output.length + 1;
      bias = adapt(i - oldI, points, oldI === 0);
      n += Math.floor(i / points);
      i %= points;
      if (!Number.isSafeInteger(n) || n > 0x10ffff || (n >= 0xd800 && n <= 0xdfff)) return null;
      output.splice(i, 0, String.fromCodePoint(n));
      i += 1;
    }
    return output.join("");
  }

  function homoglyphSkeleton(value) {
    return Array.from(value.normalize("NFKD").toLowerCase())
      .filter((character) => !/\p{M}/u.test(character))
      .map((character) => CONFUSABLES[character] || character)
      .join("")
      .replace(/[^a-z0-9]/g, "");
  }

  function isBrandHostname(hostname, brand) {
    return brand.hosts.some((host) => hostname === host || hostname.endsWith(`.${host}`));
  }

  function isSafeAuthHost(hostname) {
    return SAFE_AUTH_HOSTS.some((host) => hostname === host || hostname.endsWith(`.${host}`));
  }

  function levenshtein(a, b) {
    const row = Array.from({ length: b.length + 1 }, (_, index) => index);
    for (let i = 1; i <= a.length; i += 1) {
      let diagonal = row[0];
      row[0] = i;
      for (let j = 1; j <= b.length; j += 1) {
        const above = row[j];
        row[j] = Math.min(row[j] + 1, row[j - 1] + 1, diagonal + (a[i - 1] === b[j - 1] ? 0 : 1));
        diagonal = above;
      }
    }
    return row[b.length];
  }

  function addFinding(findings, title, detail, points) {
    if (!findings.some((finding) => finding.title === title)) {
      findings.push({ title, detail, points });
    }
  }

  function getHostname(url) {
    try {
      return new URL(url).hostname.toLowerCase().replace(/\.$/, "");
    } catch {
      return "";
    }
  }

  function getBaseLabel(hostname) {
    const labels = hostname.split(".").filter(Boolean);
    return labels.length > 1 ? labels[labels.length - 2] : (labels[0] || "");
  }

  function inspectUrl(rawUrl) {
    const findings = [];
    let url;
    try {
      url = new URL(rawUrl);
    } catch {
      return { findings, hostname: "", score: 0 };
    }

    const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
    const baseLabel = getBaseLabel(hostname);
    const labels = hostname.split(".");
    const normalizedBase = baseLabel.replace(/[^a-z0-9]/g, "");

    if (labels.some((label) => label.startsWith("xn--"))) {
      addFinding(findings, "Internationalized domain", "The hostname contains an encoded IDN label that may conceal lookalike characters.", 18);
    }
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname)) {
      addFinding(findings, "IP address used as hostname", "This page is addressed by an IP address rather than a recognizable domain.", 16);
    }
    if (url.username || url.password) {
      addFinding(findings, "Credentials embedded in URL", "The address contains user-information before the hostname, a common deception technique.", 25);
    }
    if (labels.length >= 5) {
      addFinding(findings, "Unusually nested hostname", "The hostname has several subdomains, which can hide the actual site owner.", 9);
    }
    if (hostname.length > 45) {
      addFinding(findings, "Unusually long hostname", "Long hostnames can make deceptive domains harder to inspect.", 7);
    }
    if (SUSPICIOUS_WORDS.test(hostname) && !isSafeAuthHost(hostname)) {
      addFinding(findings, "Sensitive-action wording in hostname", "The hostname includes wording often used to imitate sign-in or account-security pages.", 8);
    }

    for (const brand of BRANDS) {
      const exactDomain = isBrandHostname(hostname, brand) || brand.domains.includes(baseLabel);
      if (exactDomain) continue;

      const homoglyphMatch = labels.some((label) => {
        if (!label.startsWith("xn--")) return false;
        const decoded = decodePunycodeLabel(label);
        if (!decoded) return false;
        const decodedSkeleton = homoglyphSkeleton(decoded);
        return brand.domains.some((domain) =>
          decodedSkeleton !== domain &&
          Math.abs(decodedSkeleton.length - domain.length) <= 1 &&
          levenshtein(decodedSkeleton, domain) <= 1
        );
      });
      if (homoglyphMatch) {
        addFinding(
          findings,
          `Possible homoglyph domain (${brand.name})`,
          `An encoded hostname label resembles ${brand.name} after common lookalike characters are normalized.`,
          38
        );
        continue;
      }

      const appearsInSubdomain = labels.slice(0, -2).some((label) =>
        brand.domains.some((domain) => label.includes(domain))
      );
      if (appearsInSubdomain) {
        addFinding(
          findings,
          `Brand name in unrelated hostname (${brand.name})`,
          `The hostname mentions ${brand.name}, but its base domain is “${baseLabel}”.`,
          30
        );
        continue;
      }

      const closeMatch = brand.domains.some((domain) =>
        normalizedBase.length >= 4 &&
        Math.abs(normalizedBase.length - domain.length) <= 2 &&
        levenshtein(normalizedBase, domain) <= 2
      );
      if (closeMatch) {
        addFinding(
          findings,
          `Possible lookalike domain (${brand.name})`,
          `The base domain “${baseLabel}” closely resembles a ${brand.name} domain.`,
          34
        );
      }
    }

    for (const [key, value] of url.searchParams.entries()) {
      if (!REDIRECT_KEYS.test(key) || !value) continue;
      try {
        const destination = new URL(value, url.origin);
        if (destination.origin !== url.origin &&
            !isSafeAuthHost(url.hostname) &&
            !isSafeAuthHost(destination.hostname)) {
          addFinding(
            findings,
            "External redirect parameter",
            `The “${key}” parameter points to a different website (${destination.hostname}).`,
            15
          );
          break;
        }
      } catch {
        // Ignore malformed redirect values; other URL signals remain available.
      }
    }

    return {
      findings,
      hostname,
      score: Math.min(100, findings.reduce((total, finding) => total + finding.points, 0))
    };
  }

  function inspectPage(document, pageUrl) {
    const result = inspectUrl(pageUrl);
    const findings = result.findings.slice();
    let page;
    try {
      page = new URL(pageUrl);
    } catch {
      return { hostname: result.hostname, url: pageUrl, findings, score: result.score, scannedAt: Date.now() };
    }

    const forms = Array.from(document.querySelectorAll("form"));
    let credentialForms = 0;
    let passwordForms = 0;
    const formActions = [];
    const hiddenCredentialInputs = [];
    for (const form of forms) {
      const fields = Array.from(form.querySelectorAll("input"));
      const passwordField = fields.some((input) => input.type.toLowerCase() === "password");
      const identityField = fields.some((input) =>
        input.type.toLowerCase() === "email" ||
        /user|email|login|account/i.test(`${input.name} ${input.autocomplete} ${input.placeholder}`)
      );
      if (!passwordField && !identityField) continue;
      credentialForms += 1;
      if (passwordField) passwordForms += 1;

      let action;
      try {
        action = new URL(form.getAttribute("action") || page.href, page.href);
      } catch {
        continue;
      }
      formActions.push(action.href);
      if (passwordField && action.origin !== page.origin) {
        addFinding(
          findings,
          "Password sent to another website",
          `A sign-in form submits passwords to ${action.hostname}, not this page’s website.`,
          38
        );
      }
    }

    const allInputs = Array.from(document.querySelectorAll("input"));
    for (const input of allInputs) {
      const inputType = String(input.type || "").toLowerCase();
      const description = `${input.name || ""} ${input.autocomplete || ""} ${input.placeholder || ""} ${input.getAttribute?.("aria-label") || ""}`;
      const sensitive = inputType === "password" || inputType === "email" ||
        /user|email|login|account|pass(word)?/i.test(description);
      if (!sensitive || !isHiddenInput(document, input)) continue;
      hiddenCredentialInputs.push(input);
    }
    if (hiddenCredentialInputs.length > 0) {
      addFinding(
        findings,
        "Hidden credential input",
        `The page contains ${hiddenCredentialInputs.length} concealed input field${hiddenCredentialInputs.length === 1 ? "" : "s"} associated with account credentials.`,
        35
      );
    }

    if (hasObfuscatedInlineScript(document)) {
      addFinding(
        findings,
        "Potentially obfuscated inline script",
        "An inline script uses multiple code-obfuscation patterns; this heuristic can also match legitimate packed scripts.",
        18
      );
    }
    if (hasTransparentOverlay(document)) {
      addFinding(
        findings,
        "Transparent overlay may obscure page content",
        "A large zero-opacity element can intercept clicks or conceal the visible destination of an input.",
        18
      );
    }

    const brandClaims = getBrandClaims(document, page);
    for (const brand of brandClaims) {
      addFinding(
        findings,
        `Brand identity does not match domain (${brand.name})`,
        `The page presents ${brand.name} branding on the unrelated hostname “${page.hostname}”.`,
        credentialForms > 0 ? 30 : 18
      );
    }

    const hostingPlatform = HOSTING_PLATFORMS.find(({ suffix }) =>
      page.hostname === suffix || page.hostname.endsWith(`.${suffix}`)
    );
    if (passwordForms > 0 && hostingPlatform) {
      const title = hostingPlatform.name === "Cloudflare Quick Tunnel"
        ? "Password form on a Cloudflare Quick Tunnel"
        : "Password form on a free-hosting platform";
      addFinding(
        findings,
        title,
        `A password form is hosted on ${hostingPlatform.name} (${page.hostname}); this is a risk signal, not proof of phishing.`,
        30
      );
    }

    if (credentialForms > 0 && page.protocol !== "https:") {
      addFinding(findings, "Credentials on an unencrypted page", "A sign-in or identity form is displayed without HTTPS.", 40);
    }
    if (credentialForms > 0 && result.score >= 20) {
      addFinding(
        findings,
        "Credential form on a suspicious domain",
        "This page requests sign-in information while other domain signals look suspicious.",
        20
      );
    }

    const score = Math.min(100, findings.reduce((total, finding) => total + finding.points, 0));
    return {
      hostname: result.hostname,
      url: page.href,
      scannedAt: Date.now(),
      findings,
      score,
      credentialForms,
      formActions: Array.from(new Set(formActions))
    };
  }

  function isHiddenInput(document, input) {
    if (String(input.type || "").toLowerCase() === "hidden" || input.hidden) return true;
    let element = input;
    while (element && element !== document.documentElement) {
      const style = document.defaultView?.getComputedStyle
        ? document.defaultView.getComputedStyle(element)
        : element.style;
      if (style && (
        style.display === "none" ||
        style.visibility === "hidden" ||
        Number.parseFloat(style.opacity) === 0
      )) return true;
      element = element.parentElement;
    }
    return false;
  }

  function hasObfuscatedInlineScript(document) {
    const patterns = [
      /\beval\s*\(/i,
      /\batob\s*\(/i,
      /\bFunction\s*\(/,
      /String\s*\.\s*fromCharCode\s*\(/i,
      /\bunescape\s*\(/i,
      /\\x[0-9a-f]{2}/i
    ];
    return Array.from(document.querySelectorAll("script:not([src])")).some((script) => {
      const source = script.textContent || "";
      if (source.length < 120) return false;
      const matches = patterns.filter((pattern) => pattern.test(source)).length;
      return matches >= 2;
    });
  }

  function hasTransparentOverlay(document) {
    return Array.from(document.querySelectorAll("[style]")).some((element) => {
      const style = document.defaultView?.getComputedStyle
        ? document.defaultView.getComputedStyle(element)
        : element.style;
      if (!style || Number.parseFloat(style.opacity) > 0.05 ||
          !["fixed", "absolute"].includes(style.position) ||
          style.pointerEvents === "none" ||
          typeof element.getBoundingClientRect !== "function") return false;
      const bounds = element.getBoundingClientRect();
      return bounds.width >= 100 && bounds.height >= 60;
    });
  }

  function getBrandClaims(document, page) {
    const title = document.title || "";
    const headings = Array.from(document.querySelectorAll("h1, h2"))
      .map((heading) => heading.textContent || "")
      .join(" ");
    const identityText = homoglyphSkeleton(`${title} ${headings}`);
    const favicons = Array.from(document.querySelectorAll('link[rel~="icon"]'))
      .map((link) => link.href || link.getAttribute("href") || "")
      .filter(Boolean);

    return BRANDS.filter((brand) => {
      const brandTokens = [brand.name.replace(/[^a-z0-9]/gi, ""), ...brand.domains];
      const claimedByText = brandTokens.some((token) => identityText.includes(token));
      const claimedByFavicon = favicons.some((href) => {
        let favicon;
        try {
          favicon = new URL(href, page.href);
        } catch {
          return false;
        }
        const faviconText = homoglyphSkeleton(`${favicon.hostname} ${favicon.pathname}`);
        return isBrandHostname(favicon.hostname, brand) ||
          brandTokens.some((token) => faviconText.includes(token));
      });
      return (claimedByText || claimedByFavicon) && !isBrandHostname(page.hostname, brand);
    });
  }

  function getRedirectTargets(rawUrl) {
    const targets = [];
    const visited = new Set([rawUrl]);
    let current = rawUrl;
    for (let depth = 0; depth < 5; depth += 1) {
      let url;
      try {
        url = new URL(current);
      } catch {
        break;
      }
      const entry = Array.from(url.searchParams.entries())
        .find(([key, value]) => REDIRECT_KEYS.test(key) && value);
      if (!entry) break;
      let destination;
      try {
        destination = new URL(entry[1], url.origin).href;
      } catch {
        break;
      }
      if (visited.has(destination)) break;
      visited.add(destination);
      targets.push(destination);
      current = destination;
    }
    return targets;
  }

  function getLevel(score) {
    if (score >= 60) return "high";
    if (score >= 30) return "medium";
    return "low";
  }

  const api = { inspectUrl, inspectPage, getLevel, getHostname, getRedirectTargets, decodePunycodeLabel };
  root.PhishGuardDetector = api;
  if (typeof module !== "undefined" && module.exports) module.exports = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
