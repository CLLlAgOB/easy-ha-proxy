"use strict";
// The publish wizard's last step: it must not call a site open before HAProxy
// has checked the site's server, and must say why when that check fails.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {russianCatalogue} = require("./catalogue.js");

const SOURCE = fs.readFileSync(path.join(__dirname, "../../go/panel/web/static/js/simple.js"), "utf8")
  .replace(/\}\)\(\);\s*$/, "window.testView = {waitForSite, siteOutcome, serverFailure, describeProbe};})();");
const catalogue = russianCatalogue();

// answers: what the site's API says, poll by poll; the last one repeats.
function page(answers, {russian = false} = {}) {
  const missing = new Set();
  let polls = 0;
  const window = {
    // Every pause of the wizard passes at once.
    setTimeout: (fn) => setImmediate(fn), clearTimeout() {},
    t(key, params) {
      if (!catalogue[key]) missing.add(key);
      const text = (russian && catalogue[key]) || key;
      return text.replace(/\{(\w+)\}/g, (whole, name) => (params && name in params ? String(params[name]) : whole));
    },
  };
  const document = {addEventListener() {}, querySelector: () => null, getElementById: () => null, documentElement: {lang: "en"}};
  const fetch = async () => {
    const body = {ok: true, site: answers[Math.min(polls++, answers.length - 1)]};
    return {ok: true, status: 200, headers: {get: () => "application/json"}, json: async () => body, text: async () => JSON.stringify(body)};
  };
  vm.runInNewContext(SOURCE, {window, document, fetch, setTimeout: window.setTimeout, clearTimeout() {}, CustomEvent: class {}, console});
  return {...window.testView, missing, polls: () => polls};
}

const site = (fields) => ({url: "https://blog.example.test", status: "ok", checking: false, ...fields});
const refused = {reason: "status", code: 403, expected: 200};

test("a server HAProxy has not checked yet is waited for, and its 403 is told", async () => {
  const view = page([
    site({status: "not_published"}),
    site({checking: true}), // "UP 1/3 INI": green before any check
    site({checking: true, check: refused}),
    site({status: "down", check: refused}),
  ]);
  const [ok, text] = view.siteOutcome(await view.waitForSite("blog.example.test"));
  assert.equal(view.polls(), 4);
  assert.equal(ok, false);
  assert.match(text, /with code 403, and the gateway expects 200/);
  assert.doesNotMatch(text, /Done/);
});

test("a checked server ends the wait with Done", async () => {
  const view = page([site({checking: true}), site({})]);
  const [ok, text] = view.siteOutcome(await view.waitForSite("blog.example.test"));
  assert.equal(view.polls(), 2);
  assert.deepEqual([ok, text], [true, "Done. The site opens at https://blog.example.test."]);
});

test("a check that never settles is not a success", async () => {
  for (const fields of [{checking: true}, {checking: true, check: refused}, {status: "unknown"}, {status: "not_published"}]) {
    const view = page([site(fields)]);
    const [ok, text] = view.siteOutcome(await view.waitForSite("blog.example.test"));
    assert.equal(ok, false, JSON.stringify(fields));
    assert.ok(text);
  }
  assert.equal(page([]).siteOutcome(null)[0], false);
});

test("every reason has a sentence of its own, whole in Russian", () => {
  const view = page([], {russian: true});
  const seen = new Set();
  for (const reason of ["status", "connect", "timeout", "tls", "answer"]) {
    const text = view.serverFailure({reason, code: 403, expected: 200});
    assert.doesNotMatch(text, /[{}]|\b(the|its|server)\b/i);
    seen.add(text);
  }
  assert.equal(seen.size, 5);
  for (const status of ["ok", "certificate_soon", "partial", "down", "unknown", "certificate", "paused"]) view.siteOutcome(site({status}));
  for (const probe of [{connect_check: true, http_status: 302}, {connect_check: true, http_status: 403}, {http_status: 502}]) {
    view.describeProbe({checked: true, reachable: true, expected_status: 200, ...probe});
  }
  assert.deepEqual([...view.missing], []);
});

test("the server's answer is told before publishing", () => {
  const {describeProbe} = page([]);
  const kind = (fields) => describeProbe({checked: true, reachable: true, expected_status: 200, ...fields})[1];
  assert.equal(kind({http_status: 200}), "ok");
  assert.equal(kind({http_status: 0}), "ok");
  assert.equal(kind({http_status: 302, connect_check: true}), "ok");
  assert.equal(kind({http_status: 403, connect_check: true}), "warn");
  assert.equal(kind({http_status: 502}), "bad");
});
