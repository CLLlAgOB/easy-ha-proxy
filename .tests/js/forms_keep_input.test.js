"use strict";
// What is typed on a page stays there and is what gets saved: the site
// editor, the alert forms, the weights of the running servers and the
// question before a version is restored.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {fakeDocument, FakeElement} = require("./fake_dom.js");
const {russianCatalogue} = require("./catalogue.js");
const i18n = require("../../go/panel/web/static/js/i18n.js");

function source(name, exported) {
  const text = fs.readFileSync(path.join(__dirname, "../../go/panel/web/static/js", name), "utf8");
  return text.replace(/\}\)\(\);\s*$/, () => `window.testView = {${exported}};})();`);
}

// An element with listeners and the two selectors these pages use.
class Live extends FakeElement {
  constructor(tag, className = "", value = "") {
    super(tag);
    this.className = className;
    this.value = value;
    this.defaultValue = value;
    this.listeners = {};
  }
  get options() { return this.children; }
  addEventListener(name, run) { (this.listeners[name] ||= []).push(run); }
  fire(name) {
    for (let node = this; node; node = node.parentNode) {
      for (const run of node.listeners?.[name] || []) run({target: this});
    }
  }
  descendants() { return this.children.flatMap((child) => [child, ...(child.descendants ? child.descendants() : [])]); }
  querySelectorAll(selector) {
    const [tag, name] = selector.split(".");
    return this.descendants().filter((el) => (!tag || el.localName === tag) && el.classList.contains(name));
  }
  querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
  contains(other) { return other === this || this.descendants().includes(other); }
}

function siteEditor(rows, fields = {}, certMode = "letsencrypt") {
  const elements = {"backend-servers-body": new Live("tbody")};
  for (const [id, value] of Object.entries({"field-name": "app", "field-domain": "app.example.test",
    "field-backend-ip": "", "field-backend-port": "", ...fields})) elements[id] = new Live("input", "", value);
  const addRow = (host, port) => {
    const row = new Live("tr", "backend-row");
    row.append(new Live("input", "backend-name"), new Live("input", "backend-host", host), new Live("input", "backend-port", port));
    elements["backend-servers-body"].appendChild(row);
    return row;
  };
  const drawn = rows.map(([host, port]) => addRow(host, port));
  const document = {getElementById: (id) => elements[id] || null, addEventListener() {}, createElement: (tag) => new Live(tag),
    querySelector: (selector) => selector.includes("cert_mode") ? {value: certMode} : null, querySelectorAll: () => []};
  const window = {document, t: (text) => text, addEventListener() {}};
  const text = fs.readFileSync(path.join(__dirname, "../../go/panel/web/static/js/haproxy_site_edit.js"), "utf8");
  const errors = [];
  vm.runInNewContext(text.replace("try {", "try { window.testView = {buildSitePayloadFromForm};"),
    {window, document, console: {error: (...args) => errors.push(args), warn() {}, log() {}}});
  assert.deepEqual(errors, []);
  return {elements, rows: drawn, addRow, site: () => window.testView.buildSitePayloadFromForm(new Live("form")).site};
}

const hosts = (site) => (site.servers || []).map((server) => `${server.host}:${server.port}`).join(" ");

test("backend_ip and the only server of the list are one address", () => {
  const page = siteEditor([["192.0.2.10", "8443"]], {"field-backend-ip": "192.0.2.10", "field-backend-port": "8443"});
  page.elements["field-backend-ip"].value = "192.0.2.20";
  page.elements["field-backend-ip"].fire("change");
  page.elements["field-backend-port"].value = "9443";
  page.elements["field-backend-port"].fire("change");
  assert.equal(hosts(page.site()), "192.0.2.20:9443");

  const host = page.rows[0].querySelector(".backend-host");
  host.value = "192.0.2.30";
  host.fire("change");
  assert.equal(page.site().backend_ip, "192.0.2.30");
});

test("a stored difference is shown as the address in use, and several servers are left alone", () => {
  const stored = siteEditor([["192.0.2.10", "80"]], {"field-backend-ip": "192.0.2.99", "field-backend-port": "81"});
  assert.equal(stored.site().backend_ip, "192.0.2.10");
  assert.equal(stored.site().backend_port, 80);

  const several = siteEditor([["192.0.2.10", "80"], ["192.0.2.11", "80"]], {"field-backend-ip": "192.0.2.10", "field-backend-port": "80"});
  several.elements["field-backend-ip"].value = "192.0.2.20";
  several.elements["field-backend-ip"].fire("change");
  assert.equal(hosts(several.site()), "192.0.2.10:80 192.0.2.11:80");
});

test("a half-filled server row is named, an empty one is skipped", () => {
  const page = siteEditor([["192.0.2.10", "80"], ["", ""], ["", "80"]]);
  assert.equal(hosts(page.site()), "192.0.2.10:80");
  page.addRow("192.0.2.11", "");
  assert.throws(() => page.site(), /Invalid backend port on row 4/);
  const wrong = siteEditor([["192.0.2.10", "70000"]]);
  assert.throws(() => wrong.site(), /Invalid backend port on row 1/);
  const row = siteEditor([["", ""]]);
  row.rows[0].querySelector(".backend-port").value = "8080";
  assert.throws(() => row.site(), /Invalid backend address on row 1/);
});

test("DNS-01 without a profile is not saved as HTTP-01", () => {
  const chosen = (profile, passthrough, mode) => {
    const page = siteEditor([], {"acme_challenge_dns": "dns-01", "dns_profile": profile, "tcp_passthrough": passthrough}, mode);
    page.elements.acme_challenge_dns.checked = true;
    return page.site();
  };
  assert.throws(() => chosen("", "false"), /Select a DNS provider profile/);
  assert.equal(chosen("hetzner", "false").dns_profile, "hetzner");
  assert.equal(chosen("", "true").dns_profile, undefined);
  assert.equal(chosen("", "false", "internal").dns_profile, undefined);
});

test("the new answers are whole Russian sentences", () => {
  const translate = i18n.createTranslator(russianCatalogue());
  for (const text of [
    "Invalid backend address on row 2", "Invalid backend port on row 2", "Select a DNS provider profile",
    "Choose another name: 'stats' is a name the HAProxy configuration uses itself.",
    "This name is the address of the control panel or of the Authelia sign-in page, so no site can use it.",
    "Backend set 'office' does not exist. The entry keeps the addresses it had and no longer follows a backend set.",
    "Address 1 of a backend set must be an entry with a host. The entry keeps the addresses it had and no longer follows a backend set.",
    "The site came back paused. The certificate authority 'office' is not trusted for client authentication. Enable it on the Certificates page first.",
    "The site came back paused. The certificate authority 'office' is not trusted for client authentication. Enable it on the Certificates page first. The site is back, but its Authelia login rule could not be added; add a one_factor rule for it on the Authelia access rules page.",
    "Select these countries on the global GeoIP page first: DE, FR",
    "The site was there already and keeps its present settings; only the text and files of its access page were put back.",
    "The server list has '192.0.2.10:80', but backend_ip and backend_port have '192.0.2.20:80'. HAProxy uses the list, so enter the same address in both.",
    "Address 1 of a backend set must be an entry with a host", "backend_presets must be a list of backend sets",
    "The addresses of the backend set are not written correctly; save it again on the Backend sets page",
    "YAML aliases are not allowed",
    "May be left empty if a backend server list is defined below. With a single server, these fields and its row in the list change together; with several, only the list is used.",
  ]) {
    const russian = translate(text);
    assert.notEqual(russian, text);
    assert.match(russian, /[а-я]/i, text);
  }
});

test("the trash page says when only the access page came back", async () => {
  const {document, elements} = fakeDocument();
  const events = [];
  document.dispatchEvent = (event) => events.push(event);
  const note = "The site was there already and keeps its present settings; only the text and files of its access page were put back.";
  const translate = i18n.createTranslator(russianCatalogue());
  const window = {t: translate, confirm: () => true, EasyHaProxyTime: {dateTime: String}};
  const answers = {restore: {ok: true, name: "help", page_only: true, message: note, warning: note}, trash: {ok: true, items: []}};
  vm.runInNewContext(source("trash.js", "restore"), {window, document, console, CustomEvent: class {},
    fetch: async (path) => ({ok: true, status: 200, json: async () => answers[path.split("/").at(-1)]})});
  window.testView.restore({source: "panel", id: "1", kind: "site", name: "help"});
  await settle();
  const shown = elements.get("tr-result").textContent;
  assert.ok(shown.includes(translate(note)), shown);
  assert.doesNotMatch(shown, /HAProxy/);
  assert.equal(events.length, 0);
});

function defer() {
  let done;
  const promise = new Promise((resolve) => { done = resolve; });
  return {promise, done};
}
const settle = async () => { for (let i = 0; i < 20; i++) await null; };

test("the restore question goes away as soon as another version is asked for", async () => {
  const {document, elements} = fakeDocument();
  document.getElementById("ch-left").value = "v2";
  document.getElementById("ch-right").value = "applied";
  const answer = defer();
  const window = {t: (text) => text, addEventListener() {}, EasyHaProxyTime: {formatter: () => new Intl.DateTimeFormat("en")}};
  vm.runInNewContext(source("config_history.js", "loadDiff"), {window, document, Intl, URLSearchParams, console, fetch: () => answer.promise});
  document.getElementById("ch-confirm").hidden = false;
  const loading = window.testView.loadDiff();
  assert.equal(elements.get("ch-confirm").hidden, true);
  answer.done({ok: false, status: 500, json: async () => ({ok: false, error: "no"})});
  await loading;
  assert.equal(elements.get("ch-confirm").hidden, true);
});

test("a timed refresh does not take away a weight that is being typed", async () => {
  const host = new Live("div");
  const input = new Live("input");
  host.appendChild(input);
  const {document} = fakeDocument();
  const other = document.getElementById;
  document.getElementById = (id) => id === "rt-list" ? host : other(id);
  const answers = [];
  const window = {t: (text) => text, addEventListener() {}, setInterval() {}, EasyHaProxyTime: {formatter: () => new Intl.DateTimeFormat("en")}};
  vm.runInNewContext(source("haproxy_backends.js", "load"), {window, document, Intl, console,
    fetch: () => { const answer = defer(); answers.push(answer); return answer.promise; }});
  const reply = {ok: true, status: 200, json: async () => ({ok: true, backends: []})};
  const {load} = window.testView;

  document.activeElement = input;
  load(true);
  await settle();
  assert.equal(answers.length, 0, "asked while a weight is typed");

  document.activeElement = null;
  const late = load(true);
  document.activeElement = input;
  answers[0].done(reply);
  await late;
  assert.ok(host.contains(input), "an answer on its way replaced the field");

  const own = load();
  answers[1].done(reply);
  await own;
  assert.ok(!host.contains(input), "a load asked for draws the list");
});

test("the chosen mute term and the other form outlive a refresh and a save", async () => {
  const {document} = fakeDocument({createElement: (tag) => new Live(tag), body: {dataset: {}}});
  const role = new Live("div");
  role.dataset.superadmin = "true";
  const known = new Map([["al-role", role]]);
  document.getElementById = (id) => {
    if (!known.has(id)) known.set(id, new Live("div"));
    return known.get(id);
  };
  const state = {ok: true, ts: 1, config: {recipient: "stored@example.org"}, catalogue: [], pending: [],
    active: [{rule: "cert", subject: "app", severity: "warning", state: "firing"}]};
  const window = {t: (text) => text, addEventListener() {}, setInterval() {}, setTimeout, location: {search: ""},
    EasyHaProxyTime: {formatter: () => new Intl.DateTimeFormat("en")},
    EasyHaProxyAlertText: {text: (value) => value}};
  vm.runInNewContext(source("alerts.js", "refresh, save, renderActive"), {window, document, Intl, URLSearchParams, console, Node: FakeElement,
    fetch: async () => ({ok: true, status: 200, json: async () => JSON.parse(JSON.stringify(state))})});
  const {refresh, save} = window.testView;
  await refresh();
  const selects = () => [...known.values()].flatMap((el) => el.descendants()).filter((el) => el.localName === "select" && el.listeners.change);
  const before = selects().at(-1);
  assert.ok(before, "no mute term on the page");
  before.value = "86400";
  before.fire("change");
  await refresh();
  const after = selects().at(-1);
  assert.notEqual(after, before);
  assert.equal(after.value, "86400");

  known.get("al-recipient").value = "typed@example.org";
  await save("rules", {rules: {}}, "al-rules-result");
  assert.equal(known.get("al-recipient").value, "typed@example.org");
  await save("delivery", {}, "al-save-result");
  assert.equal(known.get("al-recipient").value, "stored@example.org");
});
