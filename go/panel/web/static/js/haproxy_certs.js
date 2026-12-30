// static/js/haproxy_certs.js

document.addEventListener("DOMContentLoaded", function () {
  try {
    // -------------------------------
    // Confirming the deletion of a HAProxy certificate
    // -------------------------------
    var hapForms = document.querySelectorAll("form.cert-delete-haproxy");
    hapForms.forEach(function (form) {
      form.addEventListener("submit", function (ev) {
        var domain = form.getAttribute("data-domain") || "";
        var msg = domain
          ? "Delete the HAProxy certificate for domain " + domain + "?"
          : "Delete this HAProxy certificate?";
        if (!window.confirm(msg)) {
          ev.preventDefault();
        }
      });
    });

    // -------------------------------
    // Confirming the deletion of an LE lineage
    // -------------------------------
    var leForms = document.querySelectorAll("form.cert-delete-le");
    leForms.forEach(function (form) {
      form.addEventListener("submit", function (ev) {
        var lineage = form.getAttribute("data-lineage") || "";
        var msg = lineage
          ? "Delete the Let's Encrypt certificate " + lineage + "?"
          : "Delete the Let's Encrypt certificate?";
        if (!window.confirm(msg)) {
          ev.preventDefault();
        }
      });
    });

    // -------------------------------
    // Restoring from a backup: the file picker and the button lock
    // -------------------------------
    var backupFileInput  = document.getElementById("backup_file");
    var backupChooseBtn  = document.getElementById("backup_choose_btn");
    var backupFileName   = document.getElementById("backup_file_name");
    var backupRestoreBtn = document.getElementById("backup_restore_btn");

    if (backupFileInput && backupChooseBtn && backupFileName && backupRestoreBtn) {
      // Open the system's file dialog
      backupChooseBtn.addEventListener("click", function () {
        backupFileInput.click();
      });

      // When a file is chosen, update the caption and enable or disable the button
      backupFileInput.addEventListener("change", function () {
        var file = backupFileInput.files && backupFileInput.files[0];
        var name = file ? file.name : "";
        backupFileName.textContent = name || window.t("No file selected");
        backupRestoreBtn.disabled = !name;
      });
    }
    // -------------------------------
    // One upload field, sorted by what the file turns out to be.
    //
    // Two steps on purpose: the same file is sent once to be described and
    // once to be acted on. The gateway therefore never holds an unexamined
    // upload between two requests, and the operator sees what a file is
    // before anything is installed.
    // -------------------------------
    var materialFile = document.getElementById("material-file");
    var materialReport = document.getElementById("material-report");
    var importBtn = document.getElementById("material-import");

    function csrfToken() {
      var meta = document.querySelector('meta[name="csrf-token"]');
      return meta ? meta.getAttribute("content") || "" : "";
    }

    function line(text, tone) {
      var div = document.createElement("div");
      if (tone) div.style.color = "var(--" + tone + ")";
      div.textContent = text;
      return div;
    }

    function describe(payload) {
      materialReport.textContent = "";
      materialReport.appendChild(line("Format: " + (payload.format || "?")));
      (payload.authorities || []).forEach(function (ca) {
        materialReport.appendChild(
          line(
            (ca.self_signed ? "Root authority: " : "Intermediate authority: ") +
              ca.subject + "  (until " + ca.not_after + ")"
          )
        );
      });
      var server = payload.server_certificate;
      if (server) {
        materialReport.appendChild(
          line(
            "Server certificate: " + server.subject +
              (server.dns_names && server.dns_names.length
                ? "  [" + server.dns_names.join(", ") + "]"
                : "") +
              "  (until " + server.not_after + ")"
          )
        );
      }
      (payload.problems || []).forEach(function (text) {
        materialReport.appendChild(line("! " + window.t(text), "error"));
      });
      (payload.actions || []).forEach(function (text) {
        materialReport.appendChild(line("Will " + text, "success"));
      });
      (payload.completed || []).forEach(function (text) {
        materialReport.appendChild(line("Done: " + text, "success"));
      });
    }

    function materialBody() {
      var body = new FormData();
      body.append("file", materialFile.files[0]);
      body.append("password", document.getElementById("material-password").value);
      body.append("name", document.getElementById("material-ca-name").value.trim());
      body.append("domain", document.getElementById("material-domain").value.trim());
      return body;
    }

    function send(path, body, done) {
      fetch(path, {
        method: "POST",
        credentials: "same-origin",
        headers: { "X-CSRFToken": csrfToken(), Accept: "application/json" },
        body: body
      })
        .then(async function (response) {
          const result = await response.json().catch(() => null);
          if (!response.ok || !result) {
            const translate = window.t || ((message) => message);
            throw new Error(result?.error || result?.message || `${translate("Request failed")} (HTTP ${response.status})`);
          }
          return result;
        })
        .then(done)
        .catch(function (err) {
          materialReport.textContent = "";
          materialReport.appendChild(line(err.message, "error"));
        });
    }

    if (materialFile && materialReport && importBtn) {
      document.getElementById("material-choose").addEventListener("click", function () {
        materialFile.click();
      });
      materialFile.addEventListener("change", function () {
        var file = materialFile.files && materialFile.files[0];
        // The span is exempt from translation because a file name is the
        // operating system's, so the placeholder is translated here.
        document.getElementById("material-name").textContent =
          file ? file.name : window.t("No file selected");
        importBtn.hidden = true;
        materialReport.textContent = "";
      });

      document.getElementById("material-inspect").addEventListener("click", function () {
        if (!materialFile.files || !materialFile.files[0]) {
          materialReport.textContent = "";
          materialReport.appendChild(line("Select a file first.", "error"));
          return;
        }
        materialReport.textContent = "…";
        send("/haproxy/certs/inspect", materialBody(), function (payload) {
          describe(payload);
          if (!payload.ok) {
            materialReport.appendChild(line(payload.error || "Unreadable file", "error"));
            importBtn.hidden = true;
            return;
          }
          importBtn.hidden = !(payload.actions && payload.actions.length);
        });
      });

      importBtn.addEventListener("click", function () {
        materialReport.textContent = "…";
        var body = materialBody();
        if (importBtn.dataset.replace === "yes") body.append("replace", "true");
        send("/haproxy/certs/import", body, function (payload) {
          describe(payload);
          if (payload.ok) {
            importBtn.hidden = true;
            delete importBtn.dataset.replace;
            // A GET, not reload(): this page is reached by form POSTs, and
            // reload() offers to resend the last one -- which replays whatever
            // action it was and reports a failure for work already done.
            window.setTimeout(function () {
              window.location.assign(window.location.pathname);
            }, 1200);
            return;
          }
          materialReport.appendChild(line(window.t(payload.error || "It was not installed"), "error"));
          if (payload.needs_replace) {
            importBtn.dataset.replace = "yes";
            importBtn.textContent = "Replace and install";
          }
        });
      });
    }
  } catch (e) {
    console.error("[haproxy_certs] JS error:", e);
  }
});
