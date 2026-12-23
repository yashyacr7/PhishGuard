"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const detector = require("../detector.js");

test("responds to an on-demand scan request with the current page report", async () => {
  let messageListener;
  const context = {
    PhishGuardDetector: detector,
    document: {
      documentElement: { append() {} },
      addEventListener() {},
      getElementById: () => null,
      querySelectorAll: () => []
    },
    location: { href: "https://example.test/" },
    MutationObserver: class {
      observe() {}
    },
    Node: { ELEMENT_NODE: 1 },
    chrome: {
      storage: {
        local: {
          get: async () => ({})
        }
      },
      runtime: {
        lastError: null,
        sendMessage: (_message, callback) => callback(),
        onMessage: {
          addListener: (listener) => {
            messageListener = listener;
          }
        }
      }
    }
  };
  vm.runInNewContext(fs.readFileSync(require.resolve("../content.js"), "utf8"), context);

  let response;
  await new Promise((resolve) => {
    const channelOpen = messageListener({ type: "PHISHGUARD_SCAN_NOW" }, {}, (value) => {
      response = value;
      resolve();
    });
    assert.equal(channelOpen, true);
  });

  assert.equal(response.report.hostname, "example.test");
  assert.equal(response.report.score, 0);
});

test("suppresses findings for an exact trusted hostname", async () => {
  let messageListener;
  const context = {
    PhishGuardDetector: detector,
    document: {
      documentElement: { append() {} },
      addEventListener() {},
      getElementById: () => null,
      querySelectorAll: () => []
    },
    location: { href: "https://paypa1.example/login" },
    MutationObserver: class {
      observe() {}
    },
    Node: { ELEMENT_NODE: 1 },
    chrome: {
      storage: {
        local: {
          get: async () => ({ trustedHosts: ["paypa1.example"] })
        }
      },
      runtime: {
        lastError: null,
        sendMessage: (_message, callback) => callback(),
        onMessage: {
          addListener: (listener) => {
            messageListener = listener;
          }
        }
      }
    }
  };
  vm.runInNewContext(fs.readFileSync(require.resolve("../content.js"), "utf8"), context);

  const response = await new Promise((resolve) => {
    messageListener({ type: "PHISHGUARD_SCAN_NOW" }, {}, resolve);
  });
  assert.equal(response.report.trusted, true);
  assert.equal(response.report.score, 0);
  assert.equal(response.report.findings.length, 0);
});
