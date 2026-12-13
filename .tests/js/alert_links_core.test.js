// Behaviour of alert_links_core.js: which page an alert opens, from the
// header and from the alerts page. Run with: node --test .tests/js/
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const {russianCatalogue} = require("./catalogue.js");

const ROOT = path.join(__dirname, "../..");
const core = require(path.join(ROOT, "go/panel/web/static/js/alert_links_core.js"));

// Every rule the alert service can raise, read from its own table.
function alertRules() {
  const source = fs.readFileSync(path.join(ROOT, "go/agent/internal/alertd/rules.go"), "utf8");
  return Array.from(source.matchAll(/\{Name: "([a-z_.]+)"/g), (match) => match[1]);
}

// Every page path the panel serves, as patterns ("<name>" is one segment).
function panelPaths() {
  const source = fs.readFileSync(path.join(ROOT, "go/panel/internal/router/routes_table.go"), "utf8");
  return Array.from(source.matchAll(/Path: "([^"]+)"/g), (match) =>
    new RegExp(`^${match[1].replace(/[.*+?^${}()|[\]\\]/g, "\\$&").replace(/<[^>]+>/g, "[^/]+")}$`));
}

function served(href) {
  const pathOnly = decodeURIComponent(href.split(/[?#]/)[0]);
  return panelPaths().some((pattern) => pattern.test(pathOnly));
}

test("every rule the alert service knows opens a page the panel serves", () => {
  const rules = alertRules();
  assert.ok(rules.length >= 20, `read ${rules.length} rules from rules.go`);
  for (const rule of rules) {
    const link = core.linkFor({rule, subject: "shop", summary: ""}, "advanced");
    assert.ok(link, `${rule} has no page: add one to alert_links_core.js`);
    assert.ok(served(link.href), `${rule} opens ${link.href}, which the panel does not serve`);
  }
});

test("every label is a whole sentence in the Russian catalogue", () => {
  const messages = russianCatalogue();
  for (const label of core.labels()) {
    assert.ok(Object.prototype.hasOwnProperty.call(messages, label), `no Russian for "${label}"`);
  }
});

test("a site that is down opens that site, in the interface the operator uses", () => {
  const entry = {rule: "site.down", subject: "my shop"};
  assert.equal(core.linkFor(entry, "advanced").href, "/haproxy/sites/my%20shop/edit");
  assert.equal(core.linkFor(entry, "simple").href, "/haproxy/simple/sites/my%20shop");
  assert.ok(served(core.linkFor(entry, "simple").href));
});

test("a slow or failing backend opens its charts", () => {
  assert.equal(core.linkFor({rule: "response.slow", subject: "be_shop"}).href, "/monitoring?site=be_shop");
  assert.equal(core.linkFor({rule: "http.error_ratio", subject: "be_shop"}).href, "/monitoring?site=be_shop");
});

test("a pending reboot opens the reboot card, a pending service restart the restarts", () => {
  // The daemon's own summaries (updated/migrations.go).
  const reboot = core.linkFor({rule: "os.security_restart", subject: "host", summary: "Security updates require a server reboot"});
  const services = core.linkFor({rule: "os.security_restart", subject: "host", summary: "Some services require a restart after security updates"});
  assert.equal(reboot.href, "/system/updates/#updates-reboot-card");
  assert.equal(services.href, "/system/os-security/#oss-restarts-policy");
});

test("certificates open the certificate list", () => {
  assert.equal(core.linkFor({rule: "certificate.expiring", subject: "shop.example.test"}).href, "/haproxy/certs");
  assert.equal(core.linkFor({rule: "certificate.renewal_failed", subject: "shop.example.test"}).href, "/haproxy/certs");
});

test("an address opens what it is doing now; anything else adaptive protection", () => {
  assert.equal(core.linkFor({rule: "security.hostile_ip", subject: "192.0.2.7"}).href, "/monitoring/live?ip=192.0.2.7&window=3600");
  assert.equal(core.linkFor({rule: "security.hostile_ip", subject: "2001:db8::1"}).href, "/security/adaptive");
});

test("an unknown rule or an empty alert has no page", () => {
  assert.equal(core.linkFor({rule: "something.new", subject: "x"}), null);
  assert.equal(core.linkFor({}), null);
  assert.equal(core.linkFor(null), null);
  assert.equal(core.linkFor({rule: "site.down", subject: ""}), null);
});

test("a link is a copy: changing it does not change the next one", () => {
  const first = core.linkFor({rule: "backup.failed", subject: "local"});
  first.href = "/elsewhere";
  assert.equal(core.linkFor({rule: "backup.failed", subject: "local"}).href, "/system/backups/");
});

/* ---------- header ---------- */

const cert = (domain) => ({rule: "certificate.expiring", subject: domain, summary: ""});

test("one alert: the header opens its page", () => {
  assert.equal(core.headerLink({total: 1, items: [cert("a.example.test")]}, "advanced").href, "/haproxy/certs");
});

test("several alerts fixed on one page: the header opens that page", () => {
  const payload = {total: 3, items: [cert("a.example.test"), cert("b.example.test"), cert("c.example.test")]};
  assert.equal(core.headerLink(payload, "advanced").href, "/haproxy/certs");
});

test("alerts on different pages or objects: the header opens the alerts page", () => {
  assert.equal(core.headerLink({total: 2, items: [cert("a.example.test"), {rule: "backup.failed", subject: "local"}]}), null);
  const sites = {total: 2, items: [{rule: "site.down", subject: "a"}, {rule: "site.down", subject: "b"}]};
  assert.equal(core.headerLink(sites, "advanced"), null);
});

test("the header cannot see every alert, or one has no page: the alerts page", () => {
  assert.equal(core.headerLink({total: 7, items: [cert("a"), cert("b"), cert("c"), cert("d"), cert("e")]}), null);
  assert.equal(core.headerLink({total: 1, items: [{rule: "something.new", subject: "x"}]}), null);
  assert.equal(core.headerLink({total: 0, items: []}), null);
  assert.equal(core.headerLink(null), null);
});
