"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {fakeDocument} = require("./fake_dom.js");

const stored = {enabled: true, destinations: ["nas"], time: "05:00", quiesce: true, include_ssh: false, keep_local: 5};

// page starts the script the way the browser does; answers maps a path to the
// payload it gets, and a missing one is a server that does not answer.
async function page(answers) {
  const started = [], handlers = {}, sent = [];
  let tick;
  const {document} = fakeDocument({
    addEventListener: (type, run) => { if (type === "DOMContentLoaded") started.push(run); },
    querySelectorAll: () => document.getElementById("schedule-destinations").children
      .flatMap((label) => label.children).filter((input) => input.checked),
  });
  document.getElementById("backup-schedule-form").addEventListener = (type, run) => { handlers[type] = run; };
  const fetch = async (url, options) => {
    const name = url.replace("/system/backups/api/", "");
    if (options.method === "POST") sent.push(JSON.parse(options.body));
    if (!answers[name]) throw new TypeError("network");
    return {ok: answers[name].ok !== false, json: async () => answers[name]};
  };
  const file = path.join(__dirname, "../../go/panel/web/static/js/backup_schedule.js");
  vm.runInNewContext(fs.readFileSync(file, "utf8"), {document, fetch, setTimeout, Number, setInterval: (run) => { tick = run; },
    window: {EasyHaProxyTime: {dateTime: () => ""}}});
  started.forEach((run) => run());
  const settle = () => new Promise((resolve) => setImmediate(resolve));
  await settle();
  return {byId: (id) => document.getElementById(id), sent, answers,
    type: () => handlers.input(),
    submit: async () => { await handlers.submit({preventDefault() {}}); await settle(); },
    refresh: async () => { await tick(); await settle(); }};
}

for (const [name, broken] of [
  ["the schedule cannot be read", {schedule: {ok: false, error: "busy"}, destinations: {destinations: [{name: "nas"}]}}],
  ["the destinations cannot be read", {schedule: {schedule: stored}, destinations: {ok: false, error: "busy"}}],
  ["the server does not answer", {}],
]) {
  test(`the schedule cannot be saved while ${name}`, async () => {
    const form = await page(broken);
    assert.equal(form.byId("schedule-save").disabled, true);
    assert.notEqual(form.byId("schedule-status").textContent, "");
    form.byId("schedule-passphrase").value = "a new passphrase";
    form.type();
    await form.submit();
    assert.deepEqual(form.sent, []);

    // The first good answer fills the form although something was typed.
    form.answers.schedule = {schedule: stored};
    form.answers.destinations = {destinations: [{name: "nas"}, {name: "cloud"}]};
    await form.refresh();
    assert.equal(form.byId("schedule-save").disabled, false);
    assert.equal(form.byId("schedule-status").textContent, "");
    await form.submit();
    assert.deepEqual(form.sent, [{enabled: true, destinations: ["nas"], time: "05:00", quiesce: true, include_ssh: false,
      keep_local: 5, passphrase: "a new passphrase"}]);
  });
}

test("a refresh keeps what the operator is changing", async () => {
  const form = await page({schedule: {schedule: stored}, destinations: {destinations: [{name: "nas"}]}});
  form.byId("schedule-time").value = "06:30";
  form.type();
  await form.refresh();
  form.answers.destinations = {ok: false};
  await form.refresh();
  await form.submit();
  assert.equal(form.sent[0].time, "06:30");
  assert.deepEqual(form.sent[0].destinations, ["nas"]);
});
