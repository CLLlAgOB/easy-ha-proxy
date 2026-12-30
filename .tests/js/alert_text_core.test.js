// Behaviour of alert_text_core.js: a daemon's sentence is shown translated as
// a whole or exactly as it was written. Run with: node --test .tests/js/
"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const {russianCatalogue} = require("./catalogue.js");

const ROOT = path.join(__dirname, "../..");
const core = require(path.join(ROOT, "go/panel/web/static/js/alert_text_core.js"));
const russian = russianCatalogue();
const say = (value) => core.text(value, russian);

// Every fixed sentence a daemon reports with an alert, read from the sources.
function reportedSentences() {
  const found = new Set();
  const calls = [
    /reportAlert\((?:"[a-z_.]+"|rule|\w+),\s*[^"\n]*(?:"[\w-]+",\s*)?"([A-Z][^"%]+)"\s*[,)]/g,
    /(?:level|condition)\("[a-z_.]+",[^"\n]*(?:"host",[^"\n]*)?(?:""[^"\n]*)?"([A-Z][^"%]+)"/g,
    /Summary:\s*"([A-Z][^"%]+)"/g,
    /summary :?= "([A-Z][^"%]+)"/g
  ];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, {withFileTypes: true})) {
      const name = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(name);
      else if (name.endsWith(".go") && !name.endsWith("_test.go")) {
        const source = fs.readFileSync(name, "utf8");
        calls.forEach((call) => { for (const match of source.matchAll(call)) found.add(match[1]); });
      }
    }
  };
  ["alertd", "backupd", "certd", "controld", "healthd", "metricsd", "updated"].forEach((daemon) =>
    walk(path.join(ROOT, "go/agent/internal", daemon)));
  // Said about a condition that is closed without a message; kept as detail.
  ["The certificate is not in use", "The UDP forward no longer has a backup backend to switch to",
    "A later attempt succeeded", "SSH protection is switched off",
    "Security updates are left to the automatic installation"].forEach((detail) => found.delete(detail));
  return [...found].filter((sentence) => !sentence.endsWith(" ") );
}

test("every fixed sentence of the daemons is in the Russian catalogue", () => {
  const sentences = reportedSentences();
  assert.ok(sentences.length >= 25, `read ${sentences.length} sentences: ${sentences.join(" | ")}`);
  const missing = sentences.filter((sentence) => say(sentence) === sentence);
  assert.deepEqual(missing, []);
});

test("every sentence with a name or a number in it is in the Russian catalogue", () => {
  core.sentences.forEach((key) => assert.ok(russian[key], key));
});

test("names and numbers keep their place in the translated sentence", () => {
  assert.equal(say("Saved entries that are not in use (2): custom:a: unknown category; b.example: invalid"),
    "Сохранённые записи, которые не действуют (2): custom:a: unknown category; b.example: invalid");
  assert.equal(say("UDP forward dns-main runs on its backup backend"), "UDP-форвард dns-main работает через резервный бэкенд");
  assert.equal(say("The certificate for a.example.com expires in 9 days"), "Сертификат a.example.com истекает через 9 дн.");
  assert.equal(say("Mail cannot be delivered: 3 message(s) waiting, the oldest for 25 min"),
    "Почта не доставляется: писем в очереди — 3, самое старое ждёт 25 мин");
  assert.equal(say("Site shop is down"), "Сайт shop недоступен");
  assert.equal(say("be_shop: 12% of responses were server errors"), "be_shop: 12% ответов — ошибки сервера");
  assert.equal(say("more than 8 notifications in 5 minutes"), "больше 8 оповещений за 5 мин");
  assert.match(say("muted until 2026-12-24T10:00:00Z"), /^Приглушено до 2026-12-24/);
});

test("the list of updates is translated only when every part is known", () => {
  assert.equal(say("Software updates are available: HAProxy 3.4.10 → 3.4.11, operating-system packages (12)"),
    "Доступны обновления: HAProxy 3.4.10 → 3.4.11, пакеты ОС (12)");
  assert.equal(say("Software updates are available: HAProxy (restart with updated system libraries)"),
    "Доступны обновления: HAProxy (перезапуск с обновлёнными системными библиотеками)");
  const unknown = "Software updates are available: something new, operating-system packages (1)";
  assert.equal(say(unknown), unknown);
});

test("an unknown sentence, a value with braces and the English panel stay as written", () => {
  assert.equal(say("Some words no catalogue knows"), "Some words no catalogue knows");
  assert.equal(say("Certificate issuance failed for {days}"), "Не удалось выпустить сертификат для {days}");
  assert.equal(core.text("Site shop is down", {}), "Site shop is down");
  assert.equal(core.text(null, {}), "");
});
