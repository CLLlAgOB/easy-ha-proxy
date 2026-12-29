"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {russianCatalogue} = require("./catalogue.js");

const catalogue = russianCatalogue();
const translate = (text, params) => Object.entries(params || {}).reduce(
  (out, [key, value]) => out.replaceAll(`{${key}}`, value), catalogue[text] || `MISSING ${text}`);

function element() {
  return {
    children: [], hidden: true, textContent: "", classList: {add() {}, remove() {}, toggle() {}}, focus() {}, setAttribute() {},
    append(...nodes) { this.children.push(...nodes); }, appendChild(node) { this.children.push(node); },
    replaceChildren(...nodes) { this.children = nodes; }, querySelector() { return null; },
    text() { return this.textContent + this.children.map((c) => (typeof c === "string" ? c : c.text())).join(""); },
  };
}

function page() {
  const elements = {};
  for (const id of ["apply-status", "apply-warnings", "apply-set-aside", "apply-result-time", "apply-stdout", "apply-stderr", "apply-confirm-status"]) {
    elements[id] = element();
  }
  const document = {addEventListener() {}, dispatchEvent() {}, createElement: element, body: element(),
    getElementById: (id) => elements[id] || null, querySelector: () => null, querySelectorAll: () => []};
  const store = {};
  const window = {t: translate, clearTimeout() {}, setTimeout() {}, addEventListener() {},
    sessionStorage: {getItem: (k) => store[k] || null, setItem(k, v) { store[k] = v; }, removeItem(k) { delete store[k]; }},
    EasyHaProxyTime: {formatter: () => new Intl.DateTimeFormat("en")}};
  const file = path.join(__dirname, "../../go/panel/web/static/js/haproxy_config.js");
  const source = fs.readFileSync(file, "utf8").replace(/\}\)\(\);\s*$/,
    "window.testView = {acceptPendingTransaction, updatePendingFromServer, finishTransaction, renderApplyResult};})();");
  vm.runInNewContext(source, {window, document, console, Intl, URLSearchParams, CustomEvent: class {},
    fetch: async () => { throw new Error("offline"); }});
  return {api: window.testView, elements};
}

const pending = {ok: true, state: "pending_confirmation", transaction_id: "tx", candidate_sha256: "a".repeat(64), remaining_seconds: 60};
const uncovered = {message: "The certificate of {domain} does not cover {names}. Upload one that does; until then browsers warn visitors of these addresses.",
  params: {domain: "shop.example.test", names: "www.shop.example.test"}};

test("a warning of the apply is still there after the confirmation, translated whole", () => {
  const {api, elements} = page();
  api.acceptPendingTransaction({...pending, warnings: [uncovered]});
  assert.match(elements["apply-warnings"].text(), /www\.shop\.example\.test/);
  api.updatePendingFromServer({state: "pending_confirmation", remaining_seconds: 50, warnings: []});
  api.finishTransaction("confirmed", {ok: true, state: "confirmed", warnings: ["later"]});
  const text = elements["apply-warnings"].text();
  assert.equal(elements["apply-warnings"].hidden, false);
  assert.match(text, /В сертификате сайта shop\.example\.test нет адресов www\.shop\.example\.test/);
  assert.match(text, /later/);
});

test("a rollback says where the change went", () => {
  const id = "20261229T101112123456Z.0123456789ab";
  for (const answer of [{state: "rolled_back", set_aside_version: id}, {state: "rolled_back", safety: {set_aside_version: id}}]) {
    const {api, elements} = page();
    api.acceptPendingTransaction(pending);
    api.finishTransaction("rolled_back", answer);
    const box = elements["apply-set-aside"];
    assert.equal(box.hidden, false);
    assert.match(box.text(), /Откатившиеся изменения сохранены в истории конфигурации/);
    assert.doesNotMatch(box.text(), /MISSING/);
    assert.equal(box.children.at(-1).href, `/haproxy/config/history?version=${id}`);
  }
});

test("nothing is said when nothing was kept, or when the change stayed", () => {
  const {api, elements} = page();
  api.renderApplyResult({ok: false, state: "rolled_back"}, "");
  assert.equal(elements["apply-set-aside"].hidden, true);
  api.renderApplyResult({ok: true, state: "confirmed", set_aside_version: "x"}, "");
  assert.equal(elements["apply-set-aside"].hidden, true);
});
