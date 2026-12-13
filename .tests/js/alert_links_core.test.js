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
    const link = core.linkFor({rule, subject: "shop", summary: ""}, "advanced", "superadmin");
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
  assert.equal(core.linkFor(entry, "advanced", "superadmin").href, "/haproxy/sites/my%20shop/edit");
  assert.equal(core.linkFor(entry, "simple", "superadmin").href, "/haproxy/simple/sites/my%20shop");
  assert.ok(served(core.linkFor(entry, "simple", "superadmin").href));
});

test("a slow or failing backend opens its charts", () => {
  assert.equal(core.linkFor({rule: "response.slow", subject: "be_shop"}).href, "/monitoring?site=be_shop");
  assert.equal(core.linkFor({rule: "http.error_ratio", subject: "be_shop"}).href, "/monitoring?site=be_shop");
});

test("a pending reboot opens the reboot card, a pending service restart the restarts", () => {
  // The daemon's own summaries (updated/migrations.go).
  const reboot = core.linkFor({rule: "os.security_restart", subject: "host", summary: "Security updates require a server reboot"}, "advanced", "superadmin");
  const services = core.linkFor({rule: "os.security_restart", subject: "host", summary: "Some services require a restart after security updates"}, "advanced", "superadmin");
  assert.equal(reboot.href, "/system/updates/#updates-reboot-card");
  assert.equal(services.href, "/system/os-security/#oss-restarts-policy");
});

test("certificates open the certificate list", () => {
  assert.equal(core.linkFor({rule: "certificate.expiring", subject: "shop.example.test"}, "advanced", "superadmin").href, "/haproxy/certs");
  assert.equal(core.linkFor({rule: "certificate.renewal_failed", subject: "shop.example.test"}, "advanced", "superadmin").href, "/haproxy/certs");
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
  const first = core.linkFor({rule: "backup.failed", subject: "local"}, "advanced", "superadmin");
  first.href = "/elsewhere";
  assert.equal(core.linkFor({rule: "backup.failed", subject: "local"}, "advanced", "superadmin").href, "/system/backups/");
});

/* ---------- header ---------- */

const cert = (domain) => ({rule: "certificate.expiring", subject: domain, summary: ""});

test("one alert: the header opens its page", () => {
  assert.equal(core.headerLink({total: 1, items: [cert("a.example.test")]}, "advanced", "superadmin").href, "/haproxy/certs");
});

test("several alerts fixed on one page: the header opens that page", () => {
  const payload = {total: 3, items: [cert("a.example.test"), cert("b.example.test"), cert("c.example.test")]};
  assert.equal(core.headerLink(payload, "advanced", "superadmin").href, "/haproxy/certs");
});

test("alerts on different pages or objects: the header opens the alerts page", () => {
  assert.equal(core.headerLink({total: 2, items: [cert("a.example.test"), {rule: "backup.failed", subject: "local"}]}, "advanced", "superadmin"), null);
  const sites = {total: 2, items: [{rule: "site.down", subject: "a"}, {rule: "site.down", subject: "b"}]};
  assert.equal(core.headerLink(sites, "advanced", "superadmin"), null);
});

test("the header cannot see every alert, or one has no page: the alerts page", () => {
  assert.equal(core.headerLink({total: 7, items: [cert("a"), cert("b"), cert("c"), cert("d"), cert("e")]}, "advanced", "superadmin"), null);
  assert.equal(core.headerLink({total: 1, items: [{rule: "something.new", subject: "x"}]}, "advanced", "superadmin"), null);
  assert.equal(core.headerLink({total: 0, items: []}, "advanced", "superadmin"), null);
  assert.equal(core.headerLink(null, "advanced", "superadmin"), null);
});

/* ---------- roles ---------- */

// The paths only a superadmin may open, as the panel itself decides.
function serverSuperadminPrefixes() {
  const source = fs.readFileSync(path.join(ROOT, "go/panel/internal/security/security.go"), "utf8");
  const block = /var superadminPrefixes = \[\]string\{([\s\S]*?)\}/.exec(source);
  assert.ok(block, "superadminPrefixes not found in security.go");
  return Array.from(block[1].matchAll(/"([^"]+)"/g), (match) => match[1]);
}

test("the superadmin-only paths are the panel's own list", () => {
  assert.deepEqual(core.SUPERADMIN_PREFIXES, serverSuperadminPrefixes());
});

test("an admin who is not a superadmin never gets a link to a page closed to them", () => {
  const closed = serverSuperadminPrefixes();
  for (const rule of alertRules()) {
    for (const mode of ["advanced", "simple"]) {
      const link = core.linkFor({rule, subject: "192.0.2.7", summary: "Security updates require a server reboot"}, mode, "admin");
      if (!link) continue;
      const pathOnly = link.href.split(/[?#]/)[0];
      assert.ok(!closed.some((prefix) => pathOnly.startsWith(prefix)), `${rule} gives an admin ${link.href}`);
    }
  }
});

test("an admin keeps the pages they may open, and the alerts page for the rest", () => {
  assert.equal(core.linkFor({rule: "response.slow", subject: "be_shop"}, "advanced", "admin").href, "/monitoring?site=be_shop");
  assert.equal(core.linkFor({rule: "authelia.unavailable", subject: "authelia"}, "advanced", "admin").href, "/system/health");
  assert.equal(core.linkFor({rule: "certificate.expiring", subject: "a.example.test"}, "advanced", "admin"), null);
  assert.equal(core.linkFor({rule: "site.down", subject: "shop"}, "simple", "admin"), null);
  assert.equal(core.headerLink({total: 1, items: [cert("a.example.test")]}, "advanced", "admin"), null);
});

test("no role known (an older page): only the pages every admin may open", () => {
  assert.equal(core.linkFor({rule: "backup.failed", subject: "local"}, "advanced", undefined), null);
  assert.equal(core.linkFor({rule: "monitoring.paused", subject: "metrics"}, "advanced", undefined).href, "/monitoring");
});
