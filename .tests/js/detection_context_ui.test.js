"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const {fakeDocument} = require("./fake_dom.js");

function page() {
  const {document} = fakeDocument();
  for (const id of ["dc-exception-section", "dc-ex-reason"]) {
    Object.assign(document.getElementById(id), {scrollIntoView() {}, focus() {}});
  }
  const window = {};
  const file = path.join(__dirname, "../../go/panel/web/static/js/detection_context.js");
  const source = fs.readFileSync(file, "utf8").replace(/\}\)\(\);\s*$/, "window.testView = {prepareException};})();");
  vm.runInNewContext(source, {window, document});
  return {document, prepare: window.testView.prepareException};
}

test("an exception is prepared with the previewed method only when the settings can hold it", () => {
  const {document, prepare} = page();
  const row = {id: "observe:unusual-method-probe"};
  for (const [method, expected] of [["GET", "GET"], ["PROPFIND", "PROPFIND"], ["M-SEARCH", ""], ["RDG_OUT_DATA", ""],
    ["GO", ""], ["A".repeat(16), "A".repeat(16)], ["A".repeat(17), ""]]) {
    prepare(row, "app.example", method, "/x");
    assert.equal(document.getElementById("dc-ex-methods").value, expected, method);
    assert.equal(document.getElementById("dc-ex-value").value, "/x");
  }
});
