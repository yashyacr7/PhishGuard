# PhishGuard

PhishGuard is a privacy-first Chrome/Edge Manifest V3 extension that analyzes ordinary HTTP(S) pages for phishing indicators. It combines URL heuristics, page and form inspection, and observed cross-site redirects. Scanning is performed locally; PhishGuard does not send browsing data to a server and does not block navigation.

> **Prototype notice:** PhishGuard is a heuristic project, not a safe-browsing service. A high score is a warning to investigate, not proof of phishing; a low score does not prove a site is safe.

## Features

### Detection

- Detects typo-squatted brand domains, common homoglyphs, punycode/IDN hostnames, IP-address hosts, misleading URL credentials, unusually nested or long hostnames, and sensitive-action wording.
- Compares page title, headings, and favicon URL identity with a compact brand list when the page hostname does not match.
- Inspects credential forms for HTTP transport, cross-origin password submission, concealed credential fields, large transparent overlays, and multiple inline-script obfuscation indicators.
- Flags password forms hosted on Cloudflare Quick Tunnels and common public hosting platforms: `ngrok-free.app`, `vercel.app`, `netlify.app`, `pages.dev`, `github.io`, and `firebaseapp.com`. A hosting hostname without a password form is not flagged by this rule.
- Tracks top-level cross-site redirects. A chain of at least three hops or four distinct hosts adds a finding.
- Uses a small offline safelist of popular brand and SSO hosts to reduce common login/redirect false positives.
- Re-scans relevant DOM changes with a 400 ms debounce.

### Protection and analyst tools

- The toolbar popup requests a fresh scan and shows the score, findings, point contributions, and observed redirect trail.
- A high-risk result (60+) displays an in-page warning. Focusing a password field on a high-risk page asks the user to confirm before proceeding.
- **Trust this site** stores the exact hostname in a local allowlist and suppresses findings for that hostname. It does not automatically trust sibling subdomains.
- Copy or download a structured JSON IOC report containing the page URL and timestamp, risk score, redirect trail, form action targets, and triggered rules.
- Stores up to 100 high-risk detections locally. Use **View all** to review them and **Clear** to delete the log.
- Right-click a link and choose **Inspect link with PhishGuard** to review URL signals and nested redirect parameters parsed locally. The inspector does not open or fetch the target.

## Risk scoring

Finding points are added together and capped at 100. Scores are heuristic weights, not probabilities.

| Signal | Points |
| --- | ---: |
| Encoded IDN/punycode hostname | 18 |
| Possible brand homoglyph domain | 38 |
| Possible lookalike brand domain | 34 |
| Brand name in an unrelated hostname | 30 |
| Brand identity/title/favicon mismatch | 18, or 30 with a credential form |
| IP address used as hostname | 16 |
| Credentials embedded in URL | 25 |
| Unusually nested hostname | 9 |
| Unusually long hostname | 7 |
| Sensitive-action wording in hostname | 8 |
| External redirect parameter | 15 |
| Password form submits to another origin | 38 |
| Credential form on an unencrypted page | 40 |
| Credential form on an already suspicious domain | 20 |
| Password form on a supported public hosting/tunnel hostname | 30 |
| Concealed credential input | 35 |
| Potentially obfuscated inline script | 18 |
| Large transparent overlay | 18 |
| Long observed cross-site redirect chain | 25 |

Score levels: **low** below 30, **medium** from 30 to 59, and **high** at 60 or above. The in-page warning and password-field confirmation are high-risk behaviors; the popup shows all levels.

## How it works

1. The manifest injects `detector.js` and `content.js` into HTTP(S) pages at `document_idle`.
2. `detector.js` analyzes the URL and accessible page DOM. `content.js` sends the report to the extension service worker and schedules rescans when relevant forms, scripts, headings, favicon links, or styles change.
3. `background.js` combines the report with observed redirect hops, updates the toolbar badge, and stores the current-tab report in `chrome.storage.session`.
4. The popup asks the active tab to scan on demand. The background service worker stores trusted hostnames and the capped high-risk history in `chrome.storage.local`.
5. The context-menu inspector uses the same URL heuristics and parses nested redirect parameters without making a network request.

### Local storage and privacy

- `chrome.storage.session`: active-tab reports and redirect trails; cleared as tabs close or the browser session ends.
- `chrome.storage.local`: trusted exact hostnames and up to 100 high-risk detections; retained until the user clears browser extension data or clears the history.
- IOC exports contain full URLs and may include query parameters. Review them before sharing. They are only copied/downloaded when the user explicitly chooses an export action.

## Install in Chrome or Edge

1. Use Chrome 102+ or a compatible Chromium-based Edge version.
2. Open `chrome://extensions` or `edge://extensions` and enable **Developer mode**.
3. Select **Load unpacked** and choose this project directory.
4. Open an HTTP(S) page and click the PhishGuard toolbar icon. Refresh tabs that were already open when the extension was installed or reloaded.
5. To use the link inspector, right-click a link and choose **Inspect link with PhishGuard**.

The manifest requests `tabs`, `webNavigation`, `storage`, `contextMenus`, and `clipboardWrite` permissions, plus host access to HTTP(S) pages. Browser permission prompts are expected.

## Publish the source on GitHub

PhishGuard is a browser extension, not a website or server. GitHub can host the source code and run its tests, but it does not install or publish the extension to users automatically. To publish this project:

1. Create an empty repository on GitHub. Do not initialize it with a README, license, or `.gitignore` because those files are already in this project.
2. From this project directory, initialize Git and push the source:

   ```sh
   git init
   git add .
   git commit -m "Initial PhishGuard release"
   git branch -M main
   git remote add origin https://github.com/<YOUR-USERNAME>/PhishGuard.git
   git push -u origin main
   ```

3. GitHub Actions runs `npm test` on pushes and pull requests using Node.js 20. Check the **Actions** tab to confirm the workflow passes.
4. To share an installable source bundle, attach the project ZIP to a GitHub Release. Users can also download the repository source archive, extract it, and follow the local installation steps above.

For Chrome Web Store distribution, follow the store's submission process separately; uploading this repository or its ZIP to GitHub does not publish it to the store.

## Development and tests

Requires Node.js 18 or newer. No third-party npm packages are required. The GitHub Actions workflow runs the tests on Node.js 20.

```sh
npm test
```

The tests cover URL and form signals, public hosting and tunnel rules, title/favicon mismatches, hidden inputs, transparent overlays, obfuscated scripts, allowlist behavior, redirect parsing, and capped local history.

## Limitations

- Browser-native password managers may autofill before a field receives focus. Extensions cannot reliably disable native autofill; PhishGuard can only show a confirmation when the user focuses a password field on a page already scored high risk.
- The right-click inspector does not fetch links, follow server-side redirects, or resolve DNS. It can only inspect the supplied URL and redirect destinations embedded in its parameters.
- Brand and SSO lists are intentionally compact and are not a public-suffix-list implementation. Hosting platforms can contain legitimate applications, so their hostname is only flagged when a password form is present.
- Hidden-field, transparent-overlay, and script-obfuscation checks are static heuristics and can produce false positives or be evaded. Inspection is limited to the accessible DOM and cannot reliably see every script-generated or cross-origin embedded flow.
- Do not test by submitting real credentials. Use dummy data and systems you own or are authorized to test.

## Project layout

| File | Purpose |
| --- | --- |
| `manifest.json` | Extension metadata, permissions, and content-script registration |
| `detector.js` | URL, brand, form, DOM, and link-analysis heuristics |
| `content.js` | Page scanning, dynamic rescans, warning banner, and password-focus prompt |
| `background.js` | Report storage, redirect tracking, badge, context menu, and local history |
| `popup.html`, `popup.js`, `popup.css` | Active-tab risk dashboard and user controls |
| `inspect.html`, `link-inspector.js`, `inspect.css` | Local right-click link review page |
| `history.html`, `history.js`, `history.css` | Local high-risk detection history |
| `tests/` | Node.js test suite |
