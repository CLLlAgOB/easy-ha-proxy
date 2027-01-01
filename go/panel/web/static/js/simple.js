// Simple interface mode: publish a site, change it, and put every change into
// effect at once. Applying uses the same confirmable transaction as the
// advanced configuration page; the confirmation is sent automatically once
// this browser reaches the panel through the new configuration, which is the
// very check the advanced page asks a person to make. If that never happens,
// the gateway puts the previous configuration back by itself.
(function () {
  "use strict";

  const PENDING_KEY = "easy-ha-proxy.simple.pending-apply.v1";
  const CONFIRM_LIMIT_MS = 5 * 60 * 1000;

  function t(value, params) {
    const source = String(value == null ? "" : value);
    return typeof window.t === "function" ? window.t(source, params) : source;
  }

  function sleep(ms) {
    return new Promise((resolve) => window.setTimeout(resolve, ms));
  }

  async function api(url, options) {
    const response = await fetch(url, Object.assign({ cache: "no-store", credentials: "same-origin" }, options || {}));
    const raw = await response.text();
    let data = {};
    try {
      data = raw ? JSON.parse(raw) : {};
    } catch (_error) {
      data = { ok: false, error: t("The panel answered unexpectedly ({status}).", { status: response.status }) };
    }
    return { response, data };
  }

  function post(url, body) {
    return api(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body || {}),
    });
  }

  function show(element, text, kind) {
    if (!element) return;
    element.hidden = !text;
    element.textContent = text || "";
    element.classList.remove("simple-check--ok", "simple-check--warn", "simple-check--bad");
    if (kind) element.classList.add("simple-check--" + kind);
  }

  function setBusy(button, busy) {
    if (!button) return;
    button.disabled = busy;
    button.classList.toggle("loading", busy);
  }

  // ---------------------------------------------------------------- progress

  const STEP_TEXT = {
    save: "Saving",
    apply: "Getting a certificate and putting the configuration into effect",
    applyPlain: "Putting the configuration into effect",
    confirm: "Checking that the gateway still answers",
    check: "Checking the site",
  };

  // What the last apply warned about. The page waits for the reader then.
  let warnings = [];

  // Leaves the page after a successful change: for url, or to show the new
  // state. After a warning only by the button, with the rest of the page off,
  // because it still shows the state before the change.
  function leavePage(ms, url) {
    const go = () => (url ? window.location.assign(url) : window.location.reload());
    const result = document.getElementById("simple-progress-result");
    if (!warnings.length || !result) {
      window.setTimeout(go, ms);
    } else {
      if (!result.textContent.includes(warnings[0])) {
        result.textContent = [result.textContent].concat(warnings).filter(Boolean).join(" ");
      }
      document.querySelectorAll("#main-content button, #main-content input, #main-content select, #main-content textarea").forEach((el) => {
        el.disabled = true;
      });
      const button = document.createElement("button");
      button.type = "button";
      button.className = "btn btn-primary";
      button.textContent = t("Continue");
      button.addEventListener("click", go);
      result.appendChild(document.createElement("br"));
      result.appendChild(button);
      button.focus();
    }
    return new Promise(() => {}); // the caller must not switch its button on again
  }

  function createProgress(keys) {
    const box = document.getElementById("simple-progress");
    const list = document.getElementById("simple-steps");
    const result = document.getElementById("simple-progress-result");
    if (!box || !list) {
      return { set() {}, warn() {}, finish() {} };
    }
    list.textContent = "";
    const items = {};
    warnings = [];
    keys.forEach((key) => {
      const li = document.createElement("li");
      li.className = "simple-step-item simple-step-item--pending";
      li.textContent = t(STEP_TEXT[key]);
      list.appendChild(li);
      // The same step without a certificate to get keeps the "apply" slot.
      items[key === "applyPlain" ? "apply" : key] = li;
    });
    result.textContent = "";
    result.className = "simple-progress-result";
    box.hidden = false;
    box.scrollIntoView({ block: "nearest", behavior: "smooth" });
    return {
      set(key, state) {
        const li = items[key];
        if (!li) return;
        li.className = "simple-step-item simple-step-item--" + state;
      },
      // What did not stop the change but has to be told, with its result.
      warn(list) {
        warnings = (Array.isArray(list) ? list : []).map((item) => (
          item && typeof item === "object" ? t(item.message || "", item.params) : t(String(item || ""))
        )).filter(Boolean);
      },
      finish(ok, text) {
        notifyConfigState();
        Object.values(items).forEach((li) => {
          if (li.classList.contains("simple-step-item--running")) {
            li.className = "simple-step-item simple-step-item--" + (ok ? "done" : "failed");
          }
        });
        result.textContent = [text || ""].concat(ok ? warnings : []).filter(Boolean).join(" ");
        result.className = "simple-progress-result " + (ok ? "success" : "error");
      },
    };
  }

  // ------------------------------------------------------------------ apply

  function transactionState(data) {
    if (!data || typeof data !== "object") return "";
    if (typeof data.pending_confirmation === "string") return data.pending_confirmation.toLowerCase();
    if (data.pending_confirmation === true) return "pending_confirmation";
    return String(data.status || data.state || data.result || "").toLowerCase();
  }

  function pendingPayload(data) {
    const nested = data && typeof data.pending_confirmation === "object" ? data.pending_confirmation : {};
    const combined = Object.assign({}, data || {}, nested);
    if (!combined.transaction_id || !combined.candidate_sha256) return null;
    return { transaction_id: String(combined.transaction_id), candidate_sha256: String(combined.candidate_sha256) };
  }

  const PENDING = ["prepared", "pending", "pending_confirmation", "awaiting_confirmation", "rolling_back"];
  const CONFIRMED = ["confirmed", "committed", "applied", "success", "kept"];
  const ROLLED_BACK = ["rolled_back", "rollback", "expired", "auto_rolled_back", "reverted"];

  // The header's configuration indicator listens for this, as on the configuration page.
  function notifyConfigState() {
    document.dispatchEvent(new CustomEvent("easy-ha-proxy:config-state-changed"));
  }

  function storePending(tx) {
    try {
      window.localStorage.setItem(PENDING_KEY, JSON.stringify(tx));
    } catch (_error) { /* storage is optional */ }
  }

  function clearPending() {
    try {
      window.localStorage.removeItem(PENDING_KEY);
    } catch (_error) { /* storage is optional */ }
  }

  // A rollback takes the change out of the editors too: say where it went.
  function keptChange(data) {
    return data && data.set_aside_version
      ? " " + t("The changes that were rolled back are kept in the configuration history.") : "";
  }

  function applyFailure(data) {
    if (data && data.cert_details) {
      return t("The certificate could not be issued. Check that the site address points to this gateway, then try again.");
    }
    if (data && data.error_code === "admin_ip_lockout_risk") {
      return t(data.error);
    }
    const text = (data && (data.error || data.stderr)) || "";
    return text
      ? t("The configuration could not be put into effect: {error}", { error: t(String(text)).slice(0, 400) }) + keptChange(data)
      : t("The configuration could not be put into effect.") + keptChange(data);
  }

  async function confirmTransaction(tx, progress) {
    progress.set("confirm", "running");
    const started = Date.now();
    while (Date.now() - started < CONFIRM_LIMIT_MS) {
      await sleep(1000);
      let data;
      try {
        ({ data } = await api("/haproxy/config/apply-status?transaction_id=" + encodeURIComponent(tx.transaction_id)));
      } catch (_error) {
        continue; // HAProxy is reloading; the next poll goes through the new process
      }
      const state = transactionState(data);
      if (CONFIRMED.includes(state)) break;
      if (ROLLED_BACK.includes(state)) {
        clearPending();
        throw new Error(t("The new configuration did not pass its checks, and the previous one was put back. Nothing changed for visitors.") + keptChange(data));
      }
      if (state === "rollback_failed" || state === "failed") {
        clearPending();
        throw new Error(t("Putting the configuration into effect failed. Open the advanced mode and look at the HAProxy configuration page."));
      }
      if (data && data.candidate_reachable) {
        try {
          const { response, data: answer } = await post("/haproxy/config/confirm", tx);
          const answerState = transactionState(answer);
          if (response.ok && answer.ok !== false && !PENDING.includes(answerState)) break;
        } catch (_error) { /* try again on the next round */ }
      }
    }
    if (Date.now() - started >= CONFIRM_LIMIT_MS) {
      throw new Error(t("The gateway did not confirm the new configuration in time. It puts the previous one back by itself."));
    }
    clearPending();
    progress.set("confirm", "done");
    notifyConfigState();
  }

  // attempts > 1 tries the apply again a few seconds later: right after a
  // change that restarted Authelia, its health check may not pass at once.
  async function applyConfiguration(progress, attempts) {
    progress.set("apply", "running");
    let { data } = await post("/haproxy/config/apply", {});
    for (let left = (attempts || 1) - 1; left > 0 && !(data && (data.ok || data.pending_confirmation || data.external_drift_confirmation_required)); left--) {
      await sleep(5000);
      ({ data } = await post("/haproxy/config/apply", {}));
    }
    if (data && data.external_drift_confirmation_required && /^[0-9a-f]{64}$/i.test(String(data.active_cfg_sha256 || ""))) {
      const approved = window.confirm(t("The active haproxy.cfg contains changes made outside this interface. Applying will overwrite them. If validation, health checks, or confirmation fails, the exact currently active configuration will be restored. Continue?"));
      if (!approved) throw new Error(t("Apply cancelled. The active configuration was not changed."));
      ({ data } = await post("/haproxy/config/apply", { allow_external_drift: true, active_cfg_sha256: data.active_cfg_sha256 }));
    }
    progress.warn(data && data.warnings);
    const tx = data && data.pending_confirmation ? pendingPayload(data) : null;
    if (!tx) {
      if (data && data.ok) {
        progress.set("apply", "done");
        progress.set("confirm", "done");
        return;
      }
      throw new Error(applyFailure(data));
    }
    storePending(Object.assign({ warnings: (data && data.warnings) || [] }, tx));
    progress.set("apply", "done");
    notifyConfigState();
    await confirmTransaction(tx, progress);
  }

  // Runs the steps after a change was saved; returns true on success.
  async function putIntoEffect(keys, after) {
    const progress = createProgress(keys);
    try {
      if (keys.includes("save")) progress.set("save", "done");
      await applyConfiguration(progress);
      if (after) await after(progress);
      return true;
    } catch (error) {
      progress.finish(false, error.message || String(error));
      return false;
    }
  }

  // A transaction left pending by a closed tab is finished here.
  async function resumePending() {
    let stored = null;
    try {
      stored = JSON.parse(window.localStorage.getItem(PENDING_KEY) || "null");
    } catch (_error) { stored = null; }
    let state;
    try {
      ({ data: state } = await api("/haproxy/config/state"));
    } catch (_error) {
      return;
    }
    if (state && state.transaction_state === "pending_confirmation") {
      let tx = stored;
      if (!tx) {
        const { data } = await api("/haproxy/config/apply-status");
        tx = pendingPayload(data);
      }
      if (!tx) return;
      const progress = createProgress(["confirm"]);
      progress.warn(tx.warnings);
      try {
        await confirmTransaction(pendingPayload(tx), progress);
        progress.finish(true, t("The changes are in effect."));
        await leavePage(1200);
      } catch (error) {
        progress.finish(false, error.message);
      }
      return;
    }
    clearPending();
    const banner = document.getElementById("simple-apply-banner");
    if (banner && state && state.state === "unapplied") {
      banner.hidden = false;
    }
  }

  function initApplyBanner() {
    const button = document.getElementById("simple-apply-now");
    if (!button) return;
    button.addEventListener("click", async () => {
      setBusy(button, true);
      document.getElementById("simple-apply-banner").hidden = true;
      const ok = await putIntoEffect(["apply", "confirm"]);
      if (ok) await leavePage(0);
      setBusy(button, false);
    });
    void resumePending();
  }

  // ------------------------------------------------------------------ checks

  function debounce(fn, ms) {
    let timer = null;
    return function (...args) {
      window.clearTimeout(timer);
      timer = window.setTimeout(() => fn.apply(this, args), ms);
    };
  }

  function describeDNS(result) {
    const domain = result.domain;
    switch (result.status) {
      case "ok":
        return [t("The address points to this gateway."), "ok"];
      case "missing":
        return [result.suggested_address
          ? t("The address does not exist in DNS yet. At your domain registrar, create a record of type A: {domain} → {address}.", { domain, address: result.suggested_address })
          : t("The address does not exist in DNS yet. Create a record of type A that points it to this gateway."), result.dns_required ? "bad" : "warn"];
      case "elsewhere":
        return [result.suggested_address
          ? t("The address points to another server ({addresses}). Change its A record to {address}.", { addresses: (result.addresses || []).join(", "), address: result.suggested_address })
          : t("The address points to another server ({addresses}).", { addresses: (result.addresses || []).join(", ") }), result.dns_required ? "bad" : "warn"];
      default:
        return [t("The address could not be checked. Make sure it points to this gateway."), "warn"];
    }
  }

  function describeProbe(result) {
    if (!result.checked) {
      return [t("This address is the gateway itself, so the panel cannot check it. Make sure the service is running."), "warn"];
    }
    if (!result.reachable) {
      return [t("The gateway cannot reach this server. Check that the server is on and the address and port are right."), "bad"];
    }
    const code = result.http_status;
    const expected = result.expected_status;
    if (code && expected && code !== expected) {
      return result.connect_check
        ? [t("The server answers with code {code}, not {expected}. If you publish the site, the gateway will only check that the server accepts connections.", { code, expected }), code < 400 ? "ok" : "warn"]
        : [t("The server answers with code {code}, but the gateway expects {expected}. The site will not open until the server answers with {expected}.", { code, expected }), "bad"];
    }
    if (result.tls && result.trusted) return [t("The server answers over HTTPS with a valid certificate."), "ok"];
    if (result.tls) return [t("The server answers over HTTPS with its own certificate; the gateway will not check that certificate."), "ok"];
    return [t("The server answers."), "ok"];
  }

  // The server of a site: an address typed here, or a backend set. A set is
  // checked through its first primary address, the one that takes the
  // traffic while it answers.
  // site names the site the server is for, so that the panel can ask the
  // server what HAProxy's health check will ask it.
  function wireBackend(prefix, site) {
    const host = document.getElementById(prefix + "-host");
    if (!host) return null;
    const hostGroup = document.getElementById(prefix + "-host-group");
    const port = document.getElementById(prefix + "-port");
    const preset = document.getElementById(prefix + "-set");
    const previews = preset ? Array.from(preset.parentNode.querySelectorAll(".simple-set-preview")) : [];
    const box = document.getElementById(prefix + "-probe");
    const tls = document.getElementById(prefix + "-tls");
    const verify = document.getElementById(prefix + "-verify");
    let touched = false;
    [tls, verify].forEach((el) => el.addEventListener("change", () => { touched = true; }));
    const chosenSet = () => (preset ? preset.value : "");
    const read = () => ({
      ...(chosenSet() ? { servers_preset: chosenSet() } : { host: host.value.trim() }),
      port: Number(port.value),
      tls: tls.checked,
      verify: verify.checked,
    });
    const target = () => {
      if (!chosenSet()) return host.value.trim();
      const shown = previews.find((el) => el.dataset.set === chosenSet());
      const first = shown && shown.querySelector('li[data-role="primary"]');
      return first ? first.dataset.host : "";
    };
    let seq = 0;
    const probe = async () => {
      const mine = ++seq;
      const address = target();
      const targetPort = Number(port.value);
      if (!address || !port.validity.valid || !Number.isInteger(targetPort) || targetPort < 1) {
        show(box, "");
        return null;
      }
      // A set may hold several servers: say which one was checked.
      const label = (text) => (chosenSet() ? address + ": " + text : text);
      show(box, label(t("Checking the server…")));
      try {
        const { data } = await post("/api/haproxy/simple/backend-probe", { host: address, port: targetPort, ...(site ? site() : {}) });
        if (mine !== seq) return null;
        if (!data.ok) {
          show(box, label(t(data.error || "The server could not be checked.")), "warn");
          return null;
        }
        // One server of a set says nothing about the others: the gateway has
        // to keep finding out which of them fail.
        if (chosenSet()) data.connect_check = false;
        const [text, kind] = describeProbe(data);
        show(box, label(text), kind);
        if (!touched && data.reachable) {
          tls.checked = !!data.tls;
          verify.checked = !!(data.tls && data.trusted);
        }
        return data;
      } catch (_error) {
        if (mine === seq) show(box, label(t("The server could not be checked.")), "warn");
        return null;
      }
    };
    const later = debounce(probe, 700);
    const scheduleProbe = () => {
      seq++;
      later();
    };
    const refreshSource = () => {
      seq++;
      hostGroup.hidden = !!chosenSet();
      previews.forEach((el) => { el.hidden = el.dataset.set !== chosenSet(); });
      show(box, "");
    };
    host.addEventListener("input", scheduleProbe);
    port.addEventListener("input", scheduleProbe);
    if (preset) {
      preset.addEventListener("change", () => {
        refreshSource();
        later();
      });
    }
    refreshSource();
    return { read, probe };
  }

  function wireAccess(form, prefix) {
    const row = document.getElementById(prefix + "-two-factor-row");
    const update = () => {
      const chosen = form.querySelector('input[name="access"]:checked');
      if (row) row.hidden = !chosen || chosen.value !== "signin";
    };
    form.querySelectorAll('input[name="access"]').forEach((el) => el.addEventListener("change", update));
    update();
  }

  // Sign-in reaches only names under the sign-in domains (the session cookie
  // domains), so it is offered for the typed address only when it lies under
  // one of them. The server refuses the rest anyway; this says it early.
  function signInCovers(domains, host) {
    const name = host.trim().toLowerCase().replace(/^\.+|\.+$/g, "").replace(/^\*\./, "");
    return domains.some((d) => name === d || name.endsWith("." + d));
  }

  function wireSignInCoverage(form, input, note) {
    const domains = (form.dataset.signinDomains || "").split(" ").filter(Boolean);
    const radio = form.querySelector('input[name="access"][value="signin"]');
    if (!domains.length || !radio || radio.disabled) return;
    const option = radio.closest(".simple-choice-option");
    const update = () => {
      const value = input.value.trim();
      const outside = value.includes(".") && !signInCovers(domains, value);
      radio.disabled = outside;
      if (option) option.classList.toggle("simple-choice-option--disabled", outside);
      if (outside && radio.checked) {
        // Nothing else is chosen in its place: the publish asks for a choice.
        radio.checked = false;
        radio.dispatchEvent(new Event("change", { bubbles: true }));
      }
      if (note) note.hidden = !outside;
    };
    input.addEventListener("input", update);
    update();
  }

  function accessValue(form) {
    const chosen = form.querySelector('input[name="access"]:checked');
    return chosen ? chosen.value : "";
  }

  // Waits until HAProxy has made up its mind about the site's servers. Right
  // after a reload it calls every server UP before the first health check, and
  // a server that was fine before goes DOWN only after three failed ones.
  async function waitForSite(name) {
    const url = "/api/haproxy/simple/sites/" + encodeURIComponent(name);
    let site = null;
    for (let i = 0; i < 15; i++) {
      try {
        const { data } = await api(url);
        if (data && data.ok) {
          site = data.site;
          if (site.passthrough) return site;
          if (site.status !== "not_published" && site.status !== "unknown" && !site.checking) return site;
        }
      } catch (_error) { /* try again */ }
      await sleep(2000);
    }
    return site;
  }

  // Why the site's server fails HAProxy's health check, and what to do.
  function serverFailure(check) {
    switch (check && check.reason) {
      case "status":
        return t("The site is published, but it does not open: its server answers the gateway's check with code {code}, and the gateway expects {expected}. Visitors see error 503. If this answer is normal for the server, change the site's health check in the advanced mode.", { code: check.code, expected: check.expected });
      case "timeout":
        return t("The site is published, but it does not open: its server accepts connections and does not answer requests in time. Check that the service on the server works.");
      case "tls":
        return t("The site is published, but it does not open: the gateway could not set up an HTTPS connection to its server. Check whether the server speaks HTTPS on this port and whether its certificate is valid.");
      case "answer":
        return t("The site is published, but it does not open: its server gives no proper HTTP answer. Check that the port is right and whether the server speaks HTTPS.");
      default:
        return t("The site is published, but its server does not answer. Check that the server is running and that the address and port are right.");
    }
  }

  function siteOutcome(site) {
    if (!site) return [false, t("The changes are in effect, but the panel could not find out whether the site's server works. Look at the site's page in a minute.")];
    if (site.passthrough) return [true, t("The changes are in effect.")];
    switch (site.status) {
      case "ok":
      case "certificate_soon":
        // Still undecided when the waiting ended: a failure seen by then is
        // the likely end of it, and without one nothing is known.
        if (site.checking && site.check) return [false, serverFailure(site.check)];
        if (site.checking) return siteOutcome(null);
        return [true, t("Done. The site opens at {url}.", { url: site.url })];
      case "down":
        return [false, serverFailure(site.check)];
      case "partial":
        return [false, t("The site is published, but some of its servers fail the gateway's check. Visitors are served by the others. Look at the Backends page in the advanced mode.")];
      case "not_published":
      case "unknown":
        return siteOutcome(null);
      case "certificate":
        return [false, t("The site is published, but it has no valid certificate yet.")];
      case "paused":
        return [true, t("The site is paused.")];
      default:
        return [true, t("The changes are in effect.")];
    }
  }

  // ----------------------------------------------------------------- publish

  function initPublish() {
    const form = document.getElementById("simple-publish");
    if (!form) return;
    const domain = document.getElementById("sp-domain");
    const dnsBox = document.getElementById("sp-dns");
    const error = document.getElementById("sp-error");
    const submit = document.getElementById("sp-submit");
    const needsDNS = form.dataset.certificateSource === "letsencrypt";
    let dns = null;
    let override = false;
    let dnsSeq = 0;

    const checkDNS = async () => {
      const value = domain.value.trim().toLowerCase();
      dns = null;
      override = false;
      submit.textContent = t("Publish");
      if (!value || !value.includes(".")) {
        show(dnsBox, "");
        return null;
      }
      const mine = ++dnsSeq;
      show(dnsBox, t("Checking the address…"));
      try {
        const { data } = await post("/api/haproxy/simple/dns-check", { domain: value });
        if (mine !== dnsSeq) return null;
        if (!data.ok) {
          show(dnsBox, t(data.error), "warn");
          return null;
        }
        dns = data;
        const [text, kind] = describeDNS(data);
        show(dnsBox, text, kind);
        return data;
      } catch (_error) {
        if (mine === dnsSeq) show(dnsBox, t("The address could not be checked. Make sure it points to this gateway."), "warn");
        return null;
      }
    };
    domain.addEventListener("input", debounce(checkDNS, 600));
    const backend = wireBackend("sp", () => ({ domain: domain.value.trim().toLowerCase() }));
    wireAccess(form, "sp");
    wireSignInCoverage(form, domain, document.getElementById("sp-signin-outside"));

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      show(error, "");
      const body = {
        domain: domain.value.trim().toLowerCase(),
        ...backend.read(),
        access: accessValue(form),
        two_factor: document.getElementById("sp-two-factor").checked,
      };
      if (!body.domain) return show(error, t("Enter the site address, for example blog.example.com."));
      if (!body.access) return show(error, t("Choose who may open the site."));
      if (!body.host && !body.servers_preset) return show(error, t("Enter the address of the server the site runs on: an IP address or a host name."));
      if (!Number.isInteger(body.port) || body.port < 1 || body.port > 65535) {
        return show(error, t("The port must be a number from 1 to 65535."));
      }
      if (!dns) await checkDNS();
      if (needsDNS && dns && (dns.status === "missing" || dns.status === "elsewhere") && !override) {
        override = true;
        submit.textContent = t("Publish anyway");
        return show(error, t("The address does not point to this gateway yet, so a certificate cannot be issued. Fix the DNS record and wait a few minutes, or publish anyway if you are sure."));
      }
      setBusy(submit, true);
      const probed = await backend.probe();
      if (probed) {
        const checked = backend.read();
        if (checked.host === body.host && checked.servers_preset === body.servers_preset && checked.port === body.port) {
          body.tls = checked.tls;
          body.verify = checked.verify;
          // The answer was given over the protocol the probe chose.
          body.connect_check = !!probed.connect_check && body.tls === !!probed.tls;
        }
      }
      const progress = createProgress(["save", "apply", "confirm", "check"]);
      progress.set("save", "running");
      let created;
      try {
        ({ data: created } = await post("/api/haproxy/simple/create", body));
      } catch (_error) {
        created = { ok: false, error: t("The panel could not be reached.") };
      }
      if (!created.ok) {
        progress.finish(false, t(created.error || "The site could not be saved."));
        setBusy(submit, false);
        return;
      }
      progress.set("save", "done");
      const siteURL = form.dataset.siteUrl.replace("__name__", encodeURIComponent(created.name));
      try {
        await applyConfiguration(progress);
        progress.set("check", "running");
        const site = await waitForSite(created.name);
        const [ok, text] = siteOutcome(site);
        progress.set("check", ok ? "done" : "failed");
        progress.finish(ok, ok && body.connect_check
          ? text + " " + t("Its server answers with code {code}, so the gateway only checks that the server accepts connections.", { code: probed.http_status })
          : text);
        appendLink(siteURL);
      } catch (error) {
        progress.finish(false, (error.message || String(error)) + " " + t("The site is saved; you can put it into effect again from its page."));
        appendLink(siteURL);
      }
      form.hidden = true;
    });
  }

  function appendLink(url) {
    const result = document.getElementById("simple-progress-result");
    if (!result || !result.parentNode) return;
    const actions = document.createElement("div");
    actions.className = "simple-actions";
    const open = document.createElement("a");
    open.className = "btn btn-primary";
    open.href = url;
    open.textContent = t("Go to the site's page");
    const back = document.createElement("a");
    back.className = "btn";
    back.href = document.getElementById("simple-publish").dataset.sitesUrl;
    back.textContent = t("All sites");
    actions.append(open, back);
    result.parentNode.appendChild(actions);
  }

  // -------------------------------------------------------------- site page

  function initSite() {
    const head = document.getElementById("simple-site");
    const form = document.getElementById("ss-form");
    if (!head || !form) return;
    const error = document.getElementById("ss-error");
    const backend = wireBackend("ss", () => ({ site: head.dataset.name }));
    wireAccess(form, "ss");

    const after = async (progress) => {
      progress.set("check", "running");
      const site = await waitForSite(head.dataset.name);
      const [ok, text] = siteOutcome(site);
      progress.set("check", ok ? "done" : "failed");
      progress.finish(ok, text);
      if (ok) await leavePage(1500);
    };

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      show(error, "");
      const body = { revision: head.dataset.revision, ...backend?.read() };
      // A site whose access is not changed here sends nothing about it.
      const access = accessValue(form);
      const twoFactor = document.getElementById("ss-two-factor");
      if (access) body.access = access;
      if (access && twoFactor) body.two_factor = twoFactor.checked;
      const button = document.getElementById("ss-save");
      setBusy(button, true);
      const { data } = await post(head.dataset.update, body);
      if (!data.ok) {
        show(error, t(data.error || "The changes could not be saved."));
        setBusy(button, false);
        return;
      }
      if (data.revision) head.dataset.revision = data.revision;
      await putIntoEffect(["save", "apply", "confirm", "check"], after);
      setBusy(button, false);
    });

    const pauseTo = async (paused, button) => {
      setBusy(button, true);
      const { data } = await post(head.dataset.pause, { paused });
      if (!data.ok) {
        show(error, t(data.error || "The change could not be saved."));
        setBusy(button, false);
        return;
      }
      if (await putIntoEffect(["save", paused ? "applyPlain" : "apply", "confirm"])) await leavePage(0);
      setBusy(button, false);
    };
    const pause = document.getElementById("ss-pause");
    if (pause) pause.addEventListener("click", () => pauseTo(true, pause));
    const resume = document.getElementById("ss-resume");
    if (resume) resume.addEventListener("click", () => pauseTo(false, resume));

    const remove = document.getElementById("ss-delete");
    if (remove) {
      remove.addEventListener("click", async () => {
        if (!window.confirm(t("Delete this site? It goes to the trash and stops opening for visitors."))) return;
        setBusy(remove, true);
        const { data } = await post(head.dataset.delete, {});
        if (!data.ok) {
          show(error, t(data.error || "The site could not be deleted."));
          setBusy(remove, false);
          return;
        }
        if (await putIntoEffect(["save", "applyPlain", "confirm"])) await leavePage(0, head.dataset.sitesUrl);
        setBusy(remove, false);
      });
    }
  }

  // ------------------------------------------------------------- site list

  function initSiteList() {
    const grid = document.getElementById("simple-sites");
    if (!grid) return;
    const refresh = async () => {
      if (document.hidden) return;
      try {
        const { data } = await api(grid.dataset.endpoint);
        if (!data.ok) return;
        data.sites.forEach((site) => {
          const card = grid.querySelector('[data-site="' + CSS.escape(site.name) + '"]');
          const status = card && card.querySelector("[data-status]");
          // "Down" has more than one sentence, so the text counts too.
          if (!status || (status.dataset.status === site.status && status.dataset.text === site.status_text)) return;
          status.dataset.status = site.status;
          status.dataset.text = site.status_text;
          status.className = "simple-status simple-status--" + site.status;
          status.textContent = t(site.status_text);
        });
      } catch (_error) { /* keep what is shown */ }
    };
    window.setInterval(refresh, 20000);
  }

  // ------------------------------------------------------------- protection

  function countryName(code) {
    try {
      const lang = (window.HAPROXY_ADMIN_I18N && window.HAPROXY_ADMIN_I18N.language) || document.documentElement.lang || "en";
      return new Intl.DisplayNames([lang], { type: "region" }).of(code) || code;
    } catch (_error) {
      return code;
    }
  }

  function initProtection() {
    const box = document.getElementById("simple-protection");
    if (!box) return;
    document.querySelectorAll(".sg-country").forEach((el) => { el.textContent = countryName(el.textContent.trim()); });
    const list = document.getElementById("sg-countries");
    if (list) list.textContent = list.dataset.countries.split(",").filter(Boolean).map(countryName).join(", ");

    const profile = document.getElementById("sp-profile");
    const profileError = document.getElementById("sp-profile-error");
    if (profile) {
      profile.addEventListener("click", async () => {
        setBusy(profile, true);
        show(profileError, "");
        const { data } = await post(box.dataset.apply, { revision: box.dataset.revision });
        if (data.vars_changed) {
          const ok = await putIntoEffect(["save", "applyPlain", "confirm"]);
          if (!ok) {
            setBusy(profile, false);
            return;
          }
        }
        if (data.ok) await leavePage(0);
        show(profileError, (data.problems || [data.error]).filter(Boolean).map((p) => t(p)).join(" "));
        setBusy(profile, false);
      });
    }

    const geoBox = document.getElementById("simple-geo");
    const geoError = document.getElementById("sg-error");
    const geo = async (enabled, button) => {
      setBusy(button, true);
      show(geoError, "");
      const { data } = await post(box.dataset.geo, { enabled, country: geoBox.dataset.suggested });
      if (!data.ok) {
        show(geoError, t(data.error || "The change could not be saved."));
        setBusy(button, false);
        return;
      }
      if (!data.vars_changed || await putIntoEffect(["save", "applyPlain", "confirm"])) await leavePage(0);
      setBusy(button, false);
    };
    const on = document.getElementById("sg-on");
    if (on) on.addEventListener("click", () => geo(true, on));
    const off = document.getElementById("sg-off");
    if (off) off.addEventListener("click", () => geo(false, off));
  }

  // ----------------------------------------------------------------- access

  function generatePassword() {
    const alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const bytes = new Uint32Array(16);
    window.crypto.getRandomValues(bytes);
    return Array.from(bytes, (n) => alphabet[n % alphabet.length]).join("");
  }

  function initAccess() {
    document.querySelectorAll(".simple-generate").forEach((button) => {
      button.addEventListener("click", () => {
        const input = button.closest(".simple-password-row").querySelector(".simple-password");
        if (input) {
          input.value = generatePassword();
          input.focus();
          input.select();
        }
      });
    });
    const email = document.getElementById("ap-email");
    const username = document.getElementById("ap-username");
    if (email && username) {
      let touched = false;
      username.addEventListener("input", () => { touched = true; });
      email.addEventListener("input", () => {
        if (touched) return;
        username.value = email.value.split("@")[0].replace(/[^A-Za-z0-9._-]/g, "").slice(0, 64);
      });
    }
  }

  // An access page is set up like a site is published: check the address,
  // save, and put it into effect with the certificate.
  function initAccessPage() {
    const box = document.getElementById("simple-access-page");
    if (!box) return;
    box.querySelectorAll(".simple-copy").forEach((button) => {
      button.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(button.dataset.copy);
          button.textContent = t("Copied");
        } catch (_error) {
          window.prompt(t("Copy the link"), button.dataset.copy);
        }
      });
    });
    const form = document.getElementById("sa-page-form");
    if (!form) return;
    const domain = document.getElementById("sa-page-domain");
    const dnsBox = document.getElementById("sa-page-dns");
    const error = document.getElementById("sa-page-error");
    const submit = document.getElementById("sa-page-submit");
    const needsDNS = box.dataset.certificateSource === "letsencrypt";
    const label = submit.textContent;
    let dns = null;
    let override = false;
    let dnsSeq = 0;

    const checkDNS = async () => {
      const value = domain.value.trim().toLowerCase();
      dns = null;
      override = false;
      submit.textContent = label;
      if (!value || !value.includes(".")) {
        show(dnsBox, "");
        return null;
      }
      const mine = ++dnsSeq;
      show(dnsBox, t("Checking the address…"));
      try {
        const { data } = await post("/api/haproxy/simple/dns-check", { domain: value });
        if (mine !== dnsSeq) return null;
        if (!data.ok) {
          show(dnsBox, t(data.error), "warn");
          return null;
        }
        dns = data;
        const [text, kind] = describeDNS(data);
        show(dnsBox, text, kind);
        return data;
      } catch (_error) {
        if (mine === dnsSeq) show(dnsBox, t("The address could not be checked. Make sure it points to this gateway."), "warn");
        return null;
      }
    };
    domain.addEventListener("input", debounce(checkDNS, 600));
    if (domain.value.trim()) checkDNS();

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      show(error, "");
      const value = domain.value.trim().toLowerCase();
      if (!value || !value.includes(".")) return show(error, t("Enter the address of the access page, for example access.example.com."));
      if (!dns) await checkDNS();
      if (needsDNS && dns && (dns.status === "missing" || dns.status === "elsewhere") && !override) {
        override = true;
        submit.textContent = t("Set it up anyway");
        return show(error, t("The address does not point to this gateway yet, so a certificate cannot be issued. Fix the DNS record and wait a few minutes, or set it up anyway if you are sure."));
      }
      setBusy(submit, true);
      const progress = createProgress(["save", "apply", "confirm"]);
      progress.set("save", "running");
      let created;
      try {
        ({ data: created } = await post(box.dataset.endpoint, { domain: value }));
      } catch (_error) {
        created = { ok: false, error: t("The panel could not be reached.") };
      }
      if (!created.ok) {
        progress.finish(false, t(created.error || "The access page could not be saved."));
        setBusy(submit, false);
        return;
      }
      progress.set("save", "done");
      try {
        await applyConfiguration(progress, 3);
        const done = t("Done. The access page opens at {url}.", { url: "https://" + created.name });
        progress.finish(true, created.message ? t(created.message) + " " + done : done);
        await leavePage(2500);
      } catch (error) {
        progress.finish(false, (error.message || String(error)) + " " + t("The access page is saved; put it into effect again with the button at the top of the page."));
        const banner = document.getElementById("simple-apply-banner");
        if (banner) banner.hidden = false;
      }
      form.hidden = true;
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    initApplyBanner();
    initPublish();
    initSite();
    initSiteList();
    initProtection();
    initAccess();
    initAccessPage();
  });
})();
