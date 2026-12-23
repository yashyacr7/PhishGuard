"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function createStorageArea() {
  const values = {};
  return {
    values,
    async get(keys) {
      if (typeof keys === "string") return { [keys]: values[keys] };
      if (Array.isArray(keys)) return Object.fromEntries(keys.map((key) => [key, values[key]]));
      return { ...values };
    },
    async set(updates) {
      Object.assign(values, updates);
    },
    async remove(key) {
      delete values[key];
    }
  };
}

function createEvent() {
  return { addListener(listener) { this.listener = listener; } };
}

test("keeps no more than 100 high-risk reports in local history", async () => {
  const local = createStorageArea();
  const session = createStorageArea();
  const runtime = {
    onMessage: createEvent(),
    onInstalled: createEvent(),
    lastError: null,
    getURL: (path) => `chrome-extension://test/${path}`
  };
  const chrome = {
    runtime,
    storage: { local, session },
    action: {
      setBadgeBackgroundColor() {},
      setBadgeText() {}
    },
    contextMenus: {
      onClicked: createEvent(),
      removeAll(callback) { callback(); },
      create(_options, callback) { callback(); }
    },
    tabs: {
      onRemoved: createEvent(),
      create(_options, callback) { callback(); }
    },
    webNavigation: {
      onBeforeNavigate: createEvent(),
      onBeforeRedirect: createEvent(),
      onCommitted: createEvent()
    }
  };
  vm.runInNewContext(fs.readFileSync(require.resolve("../background.js"), "utf8"), { chrome, console });

  for (let index = 0; index < 101; index += 1) {
    await new Promise((resolve) => {
      runtime.onMessage.listener({
        type: "PHISHGUARD_REPORT",
        report: {
          hostname: `${index}.example.test`,
          url: `https://${index}.example.test/login`,
          scannedAt: Date.now(),
          findings: [{ title: "Test high risk", detail: "Test signal", points: 65 }],
          formActions: []
        }
      }, { tab: { id: index } }, resolve);
    });
  }

  const history = local.values.detectionHistory;
  assert.equal(history.length, 100);
  assert.equal(history[0].hostname, "100.example.test");
  assert.equal(history[99].hostname, "1.example.test");
});
