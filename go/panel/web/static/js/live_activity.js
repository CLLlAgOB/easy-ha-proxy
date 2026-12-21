/* Live activity: who is hitting the gateway right now and what they get.
 *
 * One request every few seconds to /api/monitoring/live; everything else --
 * sorting, tabs, the timeline -- happens here on the answer. Filters that
 * change what is counted go back to the server; sorting does not.
 *
 * The decisions -- saved choices, filters, sort order, badges, the ban
 * action, the timeline's bars -- live in live_activity_core.js, where the
 * tests in .tests/js/ reach them.
 */
(function () {
  "use strict";

  const core = window.EasyHaProxyLive;
  const t = window.t || ((value) => String(value));
  const flag = window.countryFlagMarkup;
  const STORE = "live-activity";

  const state = Object.assign(core.defaults(), {
    paused: false,
    data: null,
    timer: null,
    inFlight: false,
  });

  function byId(id) {
    return document.getElementById(id);
  }

  function load() {
    let saved = {};
    try {
      saved = JSON.parse(window.localStorage.getItem(STORE) || "{}");
    } catch (error) {
      // Private mode or a damaged entry: defaults.
    }
    Object.assign(state, core.restoreSettings(saved));
  }

  function save() {
    try {
      window.localStorage.setItem(STORE, JSON.stringify({
        window: state.window, refresh: state.refresh, tab: state.tab, sort: state.sort,
        admin: state.admin,
      }));
    } catch (error) {
      // The choice lasts for this page only.
    }
  }

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.getAttribute("content") || "" : "";
  }

  function number(value) {
    return Number(value || 0).toLocaleString(document.documentElement.lang || undefined);
  }

  const bytes = core.bytes;

  function clock(epoch) {
    const date = new Date(Number(epoch) * 1000);
    return window.EasyHaProxyTime.time(date);
  }

  function duration(seconds) {
    return core.duration(seconds, t);
  }

  function statusBadgeNode(status) {
    const code = Number(status) || 0;
    const span = document.createElement("span");
    span.className = `la-status ${core.statusTone(code)}`;
    span.textContent = String(code || "—");
    return span;
  }

  function ipLinkNode(ip) {
    const text = String(ip || "");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "la-link la-mono";
    btn.dataset.filterIp = text;
    btn.textContent = text;
    return btn;
  }

  // How soon the server answered; a dash when it did not, never "0 ms".
  function msOrDashText(value) {
    return value === null || value === undefined ? "—" : `${number(value)} ${t("ms")}`;
  }

  // The request log for the same minutes, which reaches back further than
  // this page's hour when it is switched on.
  function requestLogLink(filter) {
    const data = state.data || {};
    const until = Math.ceil(Number(data.now) || Date.now() / 1000);
    const since = Math.floor(until - (Number(data.window) || state.window));
    const query = new URLSearchParams(Object.assign({}, filter, { since: String(since), until: String(until) }));
    return `/security/requests?${query.toString()}`;
  }

  function refusalLabel(name) {
    const labels = (state.data && state.data.refusal_labels) || {};
    return t(labels[name] || name);
  }

  /* ---------- request ---------- */

  function filters() {
    return core.requestParams({
      window: state.window,
      ip: byId("la-ip").value,
      agent: byId("la-agent").value,
      host: byId("la-host").value,
      country: byId("la-country").value,
      status: byId("la-status").value,
      q: byId("la-q").value,
      blocked: byId("la-blocked").checked,
      banned: byId("la-banned-only").checked,
      admin: state.admin,
    });
  }

  // force: drawn even while someone reads the tables -- for what they asked for.
  async function refresh(force) {
    if (state.inFlight) return;
    state.inFlight = true;
    try {
      const query = new URLSearchParams(filters());
      const response = await fetch(`/api/monitoring/live?${query}`, {
        headers: { Accept: "application/json" }, credentials: "same-origin",
      });
      const payload = await response.json().catch(() => ({}));
      byId("la-unavailable").hidden = response.ok;
      if (!response.ok) {
        byId("la-note").textContent = payload.error || t("The access log cannot be read right now");
        return;
      }
      state.data = payload;
      render(force);
      refreshDecisions();
    } catch (error) {
      byId("la-note").textContent = String(error);
    } finally {
      state.inFlight = false;
    }
  }

  function schedule() {
    window.clearTimeout(state.timer);
    if (state.paused) return;
    state.timer = window.setTimeout(async () => {
      // A hidden tab does not need a fresh answer every two seconds.
      if (!document.hidden) await refresh();
      schedule();
    }, state.refresh * 1000);
  }

  /* ---------- rendering ---------- */

  function setText(id, value) {
    const element = byId(id);
    if (element) element.textContent = value;
  }

  function tone(id, value, warnAt) {
    const card = byId(id);
    if (!card) return;
    const level = core.cardTone(value, warnAt);
    card.classList.toggle("la-warn", level === "warn");
    card.classList.toggle("la-bad", level === "bad");
  }

  function renderSummary(data) {
    const totals = data.totals || {};
    setText("la-rate", Number(totals.rate || 0).toFixed(1));
    setText("la-requests", number(totals.requests));
    setText("la-errors", number(totals.errors));
    setText("la-blocked-count", number(totals.blocked));
    setText("la-addresses", number(totals.addresses));
    setText("la-banned", number(totals.banned_now));
    setText("la-limited", number(totals.connection_limited_now));
    setText("la-connections", number(data.current_connections));
    tone("la-card-blocked", Number(totals.blocked || 0), 100);
    tone("la-card-limited", Number(totals.connection_limited_now || 0), 1);
    setText("la-updated", t("Updated at {time}", { time: clock(data.now) }));

    const note = byId("la-note");
    // Reading the log is capped so that watching it can never compete with
    // HAProxy; under a flood the page falls behind instead, and says so.
    const said = core.summaryNote(data);
    if (said.kind === "behind") {
      note.textContent = t("Heavy traffic: the data is behind the log by {duration}.", { duration: duration(said.seconds) }) + " " +
        t("Reading is capped so that watching cannot slow the gateway down.");
      note.classList.add("la-warn");
    } else if (said.kind === "partial") {
      note.textContent = t("Only the last {duration} of the window are in memory.", { duration: duration(said.seconds) });
      note.classList.add("la-warn");
    } else {
      note.textContent = t("Time window: {window} · one bar per {bucket}", { window: duration(said.seconds), bucket: duration(said.bucket) });
      note.classList.remove("la-warn");
    }
    if (!state.admin) {
      note.textContent += ` · ${t("The admin panel's own requests are not counted")}`;
    }
    if (data.aggregation_limited) {
      note.textContent += ` · ${t("Some groups were omitted because the traffic contained too many distinct values.")}`;
      note.classList.add("la-warn");
    }

    const reasons = byId("la-reasons");
    reasons.textContent = "";
    core.refusalCounts(data.refusals)
      .forEach(([name, count]) => {
        const chip = document.createElement("span");
        chip.className = "la-badge la-refused";
        chip.textContent = `${refusalLabel(name)}: ${number(count)}`;
        reasons.appendChild(chip);
      });
  }

  const TIMELINE_COLOURS = { ok: "var(--chart-success)", errors: "var(--chart-warning)", blocked: "var(--chart-error)" };

  function renderTimeline(data) {
    const svg = byId("la-timeline");
    const width = 1000;
    const height = 70;
    const parts = core.timelineRects(data.timeline || [], width, height).map((rect) =>
      `<rect x="${rect.x.toFixed(1)}" y="${rect.y.toFixed(1)}" width="${rect.width.toFixed(1)}" height="${rect.height.toFixed(1)}" fill="${TIMELINE_COLOURS[rect.part]}" opacity=".85"></rect>`
    );
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.innerHTML = parts.join("");
    // When the window starts, its middle and now: the bars alone said
    // neither how long ago a burst was nor when.
    const axis = byId("la-axis");
    if (axis) {
      const now = Number(data.now) || 0;
      const window = Number(data.window) || 0;
      const marks = [now - window, now - window / 2, now];
      axis.querySelectorAll("span").forEach((span, index) => {
        span.textContent = clock(marks[index]);
      });
    }
  }

  // What one bar holds, beside the pointer.
  function showTimelineReading(event) {
    const svg = byId("la-timeline");
    const tip = byId("la-timeline-tip");
    const data = state.data;
    const bars = (data && data.timeline) || [];
    if (!svg || !tip || !bars.length) return;
    const bounds = svg.getBoundingClientRect();
    const index = core.timelineIndex((event.clientX - bounds.left) / Math.max(1, bounds.width), bars.length);
    if (index < 0) return;
    const bar = bars[index];
    const span = core.timelineSpan(index, data);
    tip.textContent = "";
    const when = document.createElement("div");
    when.className = "la-sub";
    when.textContent = `${clock(span.from)} – ${clock(span.to)}`;
    tip.appendChild(when);
    [["ok", "Answered"], ["errors", "Errors"], ["blocked", "Refused"]].forEach(([key, label]) => {
      const row = document.createElement("div");
      const swatch = document.createElement("i");
      swatch.style.background = TIMELINE_COLOURS[key];
      row.appendChild(swatch);
      row.appendChild(document.createTextNode(`${t(label)}: ${number(bar[key])}`));
      tip.appendChild(row);
    });
    tip.hidden = false;
    const card = svg.parentElement.getBoundingClientRect();
    const x = event.clientX - card.left;
    tip.style.left = `${Math.max(4, Math.min(x + 12, card.width - tip.offsetWidth - 4))}px`;
    tip.style.top = `${bounds.top - card.top - tip.offsetHeight - 6}px`;
  }

  function bindTimeline() {
    const svg = byId("la-timeline");
    const tip = byId("la-timeline-tip");
    if (!svg || !tip) return;
    svg.addEventListener("pointermove", showTimelineReading);
    svg.addEventListener("pointerdown", showTimelineReading);
    svg.addEventListener("pointerleave", () => {
      tip.hidden = true;
    });
  }

  function sorted(rows, table) {
    return core.sortRows(rows, state.sort[table]);
  }

  // Which badges a row gets, and in what order, is core.badgeKinds.
  function appendStateBadges(parent, row) {
    const kinds = core.badgeKinds(row);
    if (!kinds.length) {
      const dash = document.createElement("span");
      dash.className = "la-sub";
      dash.textContent = "—";
      parent.appendChild(dash);
      return;
    }
    kinds.forEach((kind) => {
      if (kind === "banned") {
        const span = document.createElement("span");
        span.className = "la-badge la-ban";
        span.title = t(row.ban.label);
        span.textContent = `${t("Banned")} · ${duration(row.ban.expires_in)}`;
        parent.appendChild(span);
        return;
      }
      if (kind === "limited") {
        const c = row.connections || {};
        const span = document.createElement("span");
        span.className = "la-badge la-limit";
        span.textContent = `${t("Connection limit")} · ${c.rate}/${c.cur}`;
        parent.appendChild(span);
        return;
      }
      if (kind === "allow-listed") {
        const span = document.createElement("span");
        span.className = "la-badge la-allow";
        span.textContent = t("Allow-listed");
        parent.appendChild(span);
        return;
      }
      if (kind === "signed-in") {
        const badge = document.createElement("span");
        badge.className = "la-badge la-allow";
        badge.textContent = t("IP authorized now");
        parent.appendChild(badge);
        const sub = document.createElement("div");
        sub.className = "la-sub";
        sub.title = t("Confirmed users observed at this IP in the last 24 hours; a shared IP is not a user session");
        sub.appendChild(document.createTextNode(`${t("Users observed (last 24 hours)")}: `));
        const users = (row.authenticated_users || []).map((entry) => String(entry.username || "")).filter(Boolean);
        if (users.length) {
          users.forEach((user, idx) => {
            if (idx > 0) sub.appendChild(document.createTextNode(", "));
            const u = document.createElement("span");
            u.setAttribute("data-i18n-skip", "");
            u.setAttribute("translate", "no");
            u.textContent = user;
            sub.appendChild(u);
          });
        } else {
          sub.appendChild(document.createTextNode(t("Username not yet observed")));
        }
        parent.appendChild(sub);
        return;
      }
      const span = document.createElement("span");
      span.className = "la-badge la-refused";
      span.title = `${t("Refused in this window")}: ${row.reason || ""}`;
      span.textContent = `${t("Refused")} ×${row.blocked}: ${refusalLabel(row.reason)}`;
      parent.appendChild(span);
    });
  }

  // Which control an address gets is core.banAction: "drop & ban" for an
  // address allow-listed by itself, nothing one-click inside an allowed
  // range. Kept short so it fits the same column as the ordinary button.
  function banButtonNode(ip, banned, allowEntry) {
    const textIp = String(ip || "");
    switch (core.banAction(banned, allowEntry)) {
      case "unban": {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn";
        btn.dataset.unban = textIp;
        btn.textContent = t("Unban");
        return btn;
      }
      case "drop-and-ban": {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-danger";
        btn.dataset.forceBan = textIp;
        btn.title = t("Remove from the allow list, then ban");
        btn.textContent = t("Drop & ban");
        return btn;
      }
      case "in-allowed-range": {
        const span = document.createElement("span");
        span.className = "la-sub";
        span.title = t("Allowed by a network range: edit the allow list to ban it");
        span.textContent = t("In an allowed range");
        return span;
      }
      default: {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "btn btn-danger";
        btn.dataset.ban = textIp;
        btn.textContent = t("Ban address");
        return btn;
      }
    }
  }

  function renderAddresses(data) {
    const body = byId("la-addresses-body");
    const rows = sorted(data.addresses || [], "addresses");
    byId("la-addresses-empty").hidden = rows.length > 0;
    const frag = document.createDocumentFragment();
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      if (core.fullyRefused(row)) tr.className = "la-row-blocked";

      const ipTd = document.createElement("td");
      ipTd.appendChild(ipLinkNode(row.ip));
      const cDiv = document.createElement("div");
      appendCountryNodes(cDiv, row.country);
      ipTd.appendChild(cDiv);

      const hostTd = document.createElement("td");
      hostTd.appendChild(hostLinkNode(row.top_host));
      if (row.hosts > 1) {
        hostTd.appendChild(document.createTextNode(" "));
        const extra = document.createElement("span");
        extra.className = "la-sub";
        extra.textContent = `+${row.hosts - 1}`;
        hostTd.appendChild(extra);
      }

      const lastTd = document.createElement("td");
      lastTd.className = "la-mono";
      lastTd.appendChild(statusBadgeNode(row.last_status));
      lastTd.appendChild(document.createTextNode(" "));
      const lastPath = document.createElement("span");
      lastPath.className = "la-path";
      const lastText = `${row.last_method || ""} ${row.last_path || ""}`;
      lastPath.title = lastText;
      lastPath.textContent = lastText;
      lastTd.appendChild(lastPath);
      const lastClock = document.createElement("div");
      lastClock.className = "la-sub";
      lastClock.textContent = clock(row.last);
      lastTd.appendChild(lastClock);

      const stateTd = document.createElement("td");
      appendStateBadges(stateTd, row);

      const actTd = document.createElement("td");
      actTd.className = "la-actions";
      const stack = document.createElement("div");
      stack.className = "la-actions-stack";
      stack.appendChild(banButtonNode(row.ip, Boolean(row.ban), core.allowEntryOf(row)));
      const logLink = document.createElement("a");
      logLink.className = "la-link";
      logLink.href = `/ip/${encodeURIComponent(row.ip)}`;
      logLink.target = "_blank";
      logLink.rel = "noopener";
      logLink.textContent = t("Log lines");
      stack.appendChild(logLink);
      const reqLink = document.createElement("a");
      reqLink.className = "la-link";
      reqLink.href = requestLogLink({ client: row.ip });
      reqLink.target = "_blank";
      reqLink.rel = "noopener";
      reqLink.textContent = t("Request log");
      stack.appendChild(reqLink);
      actTd.appendChild(stack);

      tr.append(
        ipTd,
        tdNum(row.requests),
        tdText(Number(row.rate || 0).toFixed(2), "la-num"),
        tdNum(row.errors),
        tdNum(row.server_errors),
        tdNum(row.blocked),
        tdText(bytes(row.bytes), "la-num"),
        hostTd,
        lastTd,
        stateTd,
        actTd
      );
      frag.appendChild(tr);
    });
    body.replaceChildren(frag);
  }

  function renderSites(data) {
    const body = byId("la-sites-body");
    const rows = sorted(data.sites || [], "sites");
    byId("la-sites-empty").hidden = rows.length > 0;
    const frag = document.createDocumentFragment();
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      const hostTd = document.createElement("td");
      hostTd.appendChild(hostLinkNode(row.host));
      const sparkTd = document.createElement("td");
      const svg = sparklineNode(row.spark);
      if (svg) sparkTd.appendChild(svg);
      const backTd = document.createElement("td");
      backTd.className = "la-mono";
      if (row.backend) {
        const a = document.createElement("a");
        a.className = "la-link la-mono";
        a.href = `/monitoring?site=${encodeURIComponent(row.backend)}`;
        a.title = t("Charts of this site");
        a.textContent = String(row.backend);
        backTd.appendChild(a);
      } else {
        backTd.textContent = "—";
      }
      tr.append(
        hostTd,
        tdNum(row.requests),
        tdNum(row.errors),
        tdNum(row.server_errors),
        tdNum(row.blocked),
        tdNum(row.addresses),
        tdText(msOrDashText(row.p50_ms), "la-num"),
        tdText(msOrDashText(row.p95_ms), "la-num"),
        sparkTd,
        backTd
      );
      frag.appendChild(tr);
    });
    body.replaceChildren(frag);
  }

  function renderEvents(data) {
    renderRequestRows("la-events-body", "la-events-empty", data.events || []);
  }

  function renderSlow(data) {
    renderRequestRows("la-slow-body", "la-slow-empty", data.slow || []);
  }

  function appendFlagMarkup(parent, code) {
    const flagMarkup = flag(code);
    if (flagMarkup) {
      const tpl = document.createElement("template");
      tpl.innerHTML = flagMarkup;
      parent.appendChild(tpl.content);
    }
  }

  function renderRequestRows(bodyId, emptyId, rows) {
    const body = byId(bodyId);
    byId(emptyId).hidden = rows.length > 0;
    const frag = document.createDocumentFragment();
    rows.forEach((row) => {
      const key = core.eventKey(row);
      const open = state.expanded === key;
      const tr = document.createElement("tr");
      tr.className = `la-event-row${row.refusal ? " la-row-blocked" : ""}${open ? " la-open" : ""}`;
      tr.dataset.event = String(key);

      const ipTd = document.createElement("td");
      ipTd.appendChild(ipLinkNode(row.ip));
      ipTd.appendChild(document.createTextNode(" "));
      appendFlagMarkup(ipTd, row.country);
      if (row.authenticated_user) {
        const sub = document.createElement("div");
        sub.className = "la-sub";
        sub.appendChild(document.createTextNode(`${t("Authenticated user")}: `));
        const u = document.createElement("span");
        u.setAttribute("data-i18n-skip", "");
        u.setAttribute("translate", "no");
        u.textContent = String(row.authenticated_user);
        sub.appendChild(u);
        ipTd.appendChild(sub);
      }

      const hostTd = document.createElement("td");
      hostTd.appendChild(hostLinkNode(row.host));

      const pathTd = document.createElement("td");
      pathTd.className = "la-mono";
      const pathSpan = document.createElement("span");
      pathSpan.className = "la-path";
      const reqText = `${row.method || ""} ${row.path || ""}`;
      pathSpan.title = reqText;
      pathSpan.textContent = reqText;
      pathTd.appendChild(pathSpan);

      const statusTd = document.createElement("td");
      statusTd.appendChild(statusBadgeNode(row.status));

      const respTd = tdText(msOrDashText(row.response_ms), "la-num");
      respTd.title = `${t("The whole request")}: ${number(row.duration_ms)} ${t("ms")}`;

      const refTd = document.createElement("td");
      if (row.refusal) {
        const badge = document.createElement("span");
        badge.className = "la-badge la-refused";
        badge.title = String(row.ban_reason || "");
        badge.textContent = refusalLabel(row.refusal);
        refTd.appendChild(badge);
        if (row.ban_reason) {
          const reasonDiv = document.createElement("div");
          reasonDiv.className = "la-sub";
          reasonDiv.textContent = String(row.ban_reason);
          refTd.appendChild(reasonDiv);
        }
      }

      tr.append(tdText(clock(row.ts), "la-mono"), ipTd, hostTd, pathTd, statusTd, respTd, refTd);
      frag.appendChild(tr);
      if (open) frag.appendChild(detailsRowNode(row));
    });
    body.replaceChildren(frag);
  }

  function sparklineNode(values) {
    const points = core.sparkPoints(values, 90, 22);
    if (!points) return null;
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", "la-spark");
    svg.setAttribute("viewBox", "0 0 90 22");
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("aria-hidden", "true");
    const poly = document.createElementNS(ns, "polyline");
    poly.setAttribute("points", points);
    svg.appendChild(poly);
    return svg;
  }

  function tdText(text, className) {
    const td = document.createElement("td");
    if (className) td.className = className;
    td.textContent = text;
    return td;
  }

  function tdNum(value) {
    return tdText(number(value), "la-num");
  }

  function hostLinkNode(host) {
    if (!host) return document.createTextNode("—");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "la-link la-mono";
    btn.dataset.filterHost = String(host);
    btn.textContent = String(host);
    return btn;
  }

  function pathLinkNode(path) {
    const text = String(path || "");
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "la-link la-mono la-path";
    btn.dataset.filterQ = text;
    btn.title = `${text} \u2014 ${t("Only this path")}`;
    btn.textContent = text;
    return btn;
  }

  function appendCountryNodes(parent, code) {
    const flagMarkup = flag(code);
    if (flagMarkup) {
      const tpl = document.createElement("template");
      tpl.innerHTML = flagMarkup;
      parent.appendChild(tpl.content);
    }
    parent.appendChild(document.createTextNode(" "));
    const sub = document.createElement("span");
    sub.className = "la-sub";
    sub.textContent = String(code || "");
    parent.appendChild(sub);
  }

  function renderPaths(data) {
    const rows = data.paths || [];
    byId("la-paths-empty").hidden = rows.length > 0;
    const pathsFrag = document.createDocumentFragment();
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      const hostTd = document.createElement("td");
      hostTd.appendChild(hostLinkNode(row.host));
      const pathTd = document.createElement("td");
      pathTd.appendChild(pathLinkNode(row.path));
      tr.append(hostTd, pathTd, tdNum(row.requests), tdNum(row.client_errors), tdNum(row.server_errors), tdNum(row.blocked));
      pathsFrag.appendChild(tr);
    });
    byId("la-paths-body").replaceChildren(pathsFrag);

    const missing = data.not_found || [];
    byId("la-not-found-empty").hidden = missing.length > 0;
    const missingFrag = document.createDocumentFragment();
    missing.forEach((row) => {
      const tr = document.createElement("tr");
      const hostTd = document.createElement("td");
      hostTd.appendChild(hostLinkNode(row.host));
      const pathTd = document.createElement("td");
      pathTd.appendChild(pathLinkNode(row.path));
      tr.append(hostTd, pathTd, tdNum(row.not_found), tdNum(row.requests));
      missingFrag.appendChild(tr);
    });
    byId("la-not-found-body").replaceChildren(missingFrag);
  }

  function renderAgents(data) {
    const rows = data.agents || [];
    byId("la-agents-empty").hidden = rows.length > 0;
    const frag = document.createDocumentFragment();
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      const agentTd = document.createElement("td");
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "la-link la-mono la-agent";
      btn.dataset.filterAgent = String(row.agent || "");
      btn.title = t("Only this client");
      btn.textContent = String(row.agent || "");
      agentTd.appendChild(btn);
      tr.append(agentTd, tdNum(row.requests), tdNum(row.addresses), tdNum(row.blocked));
      frag.appendChild(tr);
    });
    byId("la-agents-body").replaceChildren(frag);
  }

  // One request, opened: where its time went, how it ended, and the way to
  // it in the request log.
  function detailsRowNode(row) {
    const ending = core.termination(row.term);
    const said = ending.normal
      ? t("Ended normally")
      : [ending.cause, ending.phase].filter(Boolean).map((part) => t(part)).join(", ") || t("Unknown");

    const monoSpan = (text) => {
      const s = document.createElement("span");
      s.className = "la-mono";
      s.textContent = String(text);
      return s;
    };

    const tr = document.createElement("tr");
    tr.className = "la-details";
    const td = document.createElement("td");
    td.colSpan = 7;
    const dl = document.createElement("dl");
    dl.className = "la-details-grid";

    const addItem = (label, buildValue) => {
      const dt = document.createElement("dt");
      dt.textContent = t(label);
      const dd = document.createElement("dd");
      buildValue(dd);
      dl.append(dt, dd);
    };

    addItem("Request", (dd) => dd.appendChild(monoSpan(`${row.method || ""} ${row.path || ""}`)));
    addItem("Site", (dd) => { dd.textContent = String(row.host || "—"); });
    addItem("Authenticated user", (dd) => {
      const u = document.createElement("span");
      u.setAttribute("data-i18n-skip", "");
      u.setAttribute("translate", "no");
      u.textContent = String(row.authenticated_user || "—");
      dd.appendChild(u);
    });
    addItem("Server", (dd) => dd.appendChild(monoSpan(row.backend || "—")));
    addItem("Status", (dd) => {
      dd.appendChild(statusBadgeNode(row.status));
      dd.appendChild(document.createTextNode(` · ${bytes(row.bytes)}`));
    });
    addItem("How it ended", (dd) => {
      dd.appendChild(document.createTextNode(`${said} `));
      const term = document.createElement("span");
      term.className = "la-sub la-mono";
      term.textContent = String(row.term || "");
      dd.appendChild(term);
    });
    addItem("Where the time went", (dd) => {
      const list = core.timers(row.times);
      if (!list.length) {
        dd.textContent = "—";
        return;
      }
      const box = document.createElement("div");
      box.className = "la-timers";
      list.forEach((timer) => {
        const span = document.createElement("span");
        span.appendChild(document.createTextNode(`${t(timer.label)}: `));
        const b = document.createElement("b");
        b.textContent = timer.ms === null ? "—" : `${number(timer.ms)} ${t("ms")}`;
        span.appendChild(b);
        box.appendChild(span);
      });
      dd.appendChild(box);
    });
    addItem("Client", (dd) => dd.appendChild(monoSpan(row.user_agent || "—")));
    if (row.ban_reason) {
      addItem("Ban rule", (dd) => dd.appendChild(monoSpan(row.ban_reason)));
    }
    if (row.request_id) {
      addItem("Request id", (dd) => {
        dd.appendChild(monoSpan(row.request_id));
        dd.appendChild(document.createTextNode(" "));
        const a = document.createElement("a");
        a.className = "la-link";
        a.href = requestLogLink({ request_id: row.request_id });
        a.target = "_blank";
        a.rel = "noopener";
        a.textContent = t("Find in the request log");
        dd.appendChild(a);
      });
    }

    td.appendChild(dl);
    tr.appendChild(td);
    return tr;
  }

  function renderBanned(data) {
    const banned = data.banned || [];
    byId("la-banned-empty").hidden = banned.length > 0;
    const bannedFrag = document.createDocumentFragment();
    banned.forEach((row) => {
      const tr = document.createElement("tr");
      const ipTd = document.createElement("td");
      ipTd.appendChild(ipLinkNode(row.ip));
      ipTd.appendChild(document.createTextNode(" "));
      appendCountryNodes(ipTd, row.country);
      const actTd = document.createElement("td");
      actTd.className = "la-actions";
      actTd.appendChild(banButtonNode(row.ip, true));
      tr.append(ipTd, tdText(t(row.label)), tdText(duration(row.expires_in), "la-num"), tdNum(row.requests_in_window), actTd);
      bannedFrag.appendChild(tr);
    });
    byId("la-banned-body").replaceChildren(bannedFrag);

    const limits = data.connection_limits || {};
    byId("la-limits-note").textContent =
      `${t("New connections per window")}: ${limits.burst} · ${t("Open connections")}: ${limits.concurrent}. ` +
      t("Connections over the limit are dropped before HTTP and never reach the requests list.");
    const limited = data.connection_limited || [];
    byId("la-limited-empty").hidden = limited.length > 0;
    const limitedFrag = document.createDocumentFragment();
    limited.forEach((row) => {
      const tr = document.createElement("tr");
      const ipTd = document.createElement("td");
      ipTd.appendChild(ipLinkNode(row.ip));
      ipTd.appendChild(document.createTextNode(" "));
      appendCountryNodes(ipTd, row.country);
      const actTd = document.createElement("td");
      actTd.className = "la-actions";
      actTd.appendChild(banButtonNode(row.ip, false));
      tr.append(ipTd, tdNum(row.rate), tdNum(row.cur), actTd);
      limitedFrag.appendChild(tr);
    });
    byId("la-limited-body").replaceChildren(limitedFrag);
  }

  /* ---------- ban decisions (06.6) ---------- */

  // Read from the engine's database a page at a time, below the last id
  // shown. The first page is read again now and then while the tab is open;
  // once older pages are loaded it is left alone, so the rows being read do
  // not move.
  const decisions = { rows: [], next: 0, kind: "all", pages: 0, loadedAt: 0, loading: false };
  const DECISIONS_REFRESH_MS = 30000;

  async function loadDecisions(older) {
    if (decisions.loading) return;
    decisions.loading = true;
    const note = byId("la-decisions-note");
    try {
      const params = new URLSearchParams({ kind: decisions.kind });
      if (older && decisions.next) params.set("before", String(decisions.next));
      const response = await fetch(`/api/monitoring/live/decisions?${params}`, {
        headers: { Accept: "application/json" }, credentials: "same-origin",
      });
      const payload = await response.json().catch(() => ({}));
      if (!response.ok || payload.ok === false) {
        note.textContent = payload.unavailable
          ? t("The security engine is not answering, so its decisions cannot be read.")
          : String(payload.error || response.status);
        return;
      }
      note.textContent = "";
      const rows = payload.decisions || [];
      decisions.rows = older ? decisions.rows.concat(rows) : rows;
      decisions.next = Number(payload.next || 0);
      decisions.pages = older ? decisions.pages + 1 : 1;
      decisions.loadedAt = Date.now();
      renderDecisions();
    } catch (error) {
      note.textContent = String(error);
    } finally {
      decisions.loading = false;
    }
  }

  function renderDecisions() {
    const rows = decisions.rows;
    byId("la-decisions-empty").hidden = rows.length > 0;
    byId("la-decisions-more").hidden = !decisions.next;
    const frag = document.createDocumentFragment();
    rows.forEach((row) => {
      const tr = document.createElement("tr");
      tr.appendChild(tdText(String(row.when || ""), "la-mono"));

      const ipTd = document.createElement("td");
      const ipAnchor = document.createElement("a");
      ipAnchor.className = "la-link la-mono";
      ipAnchor.href = `/ip/${encodeURIComponent(row.ip)}`;
      ipAnchor.textContent = String(row.ip || "");
      ipTd.appendChild(ipAnchor);
      ipTd.appendChild(document.createTextNode(" "));
      appendCountryNodes(ipTd, row.country);
      tr.appendChild(ipTd);

      const labelTd = document.createElement("td");
      labelTd.appendChild(document.createTextNode(t(row.label)));
      if (row.outcome) {
        labelTd.appendChild(document.createTextNode(" "));
        const sub = document.createElement("span");
        sub.className = "la-sub";
        sub.textContent = t(row.outcome);
        labelTd.appendChild(sub);
      }
      tr.appendChild(labelTd);

      tr.appendChild(tdText(String(row.code || "—"), "la-num"));
      tr.appendChild(tdText(String(row.until || "—"), "la-mono"));
      tr.appendChild(tdText(String(core.decisionWhy(row, t) || "—")));
      frag.appendChild(tr);
    });
    byId("la-decisions-body").replaceChildren(frag);
  }

  // The first page again, when the tab is open and nobody paged back.
  function refreshDecisions() {
    if (state.tab !== "decisions" || decisions.pages > 1 || reading()) return;
    if (Date.now() - decisions.loadedAt < DECISIONS_REFRESH_MS) return;
    loadDecisions(false);
  }

  function fillSelect(id, values, label) {
    const select = byId(id);
    const current = select.value;
    // A choice that is no longer in the data stays selectable (selectValues).
    const frag = document.createDocumentFragment();
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = t(label);
    frag.appendChild(blank);
    core.selectValues(values, current).forEach((value) => {
      const opt = document.createElement("option");
      opt.value = String(value);
      opt.textContent = String(value);
      frag.appendChild(opt);
    });
    select.replaceChildren(frag);
    select.value = current;
  }

  function renderSorting() {
    document.querySelectorAll("[data-panel]").forEach((panel) => {
      const table = panel.dataset.panel;
      if (!state.sort[table]) return;
      panel.querySelectorAll("th[data-sort]").forEach((th) => {
        const active = th.dataset.sort === state.sort[table].key;
        th.setAttribute("aria-sort", active ? (state.sort[table].dir > 0 ? "ascending" : "descending") : "none");
      });
    });
  }

  // Someone is reading the tables: the pointer is on them, or text in them
  // is selected. Rebuilding them every few seconds lost the selection, the
  // tooltip and the row being looked at.
  function reading() {
    if (state.hovering) return true;
    const selection = window.getSelection ? window.getSelection() : null;
    if (!selection || selection.isCollapsed || !selection.anchorNode) return false;
    const card = byId("la-tables-card");
    return Boolean(card && card.contains(selection.anchorNode));
  }

  function renderTables(data) {
    renderAddresses(data);
    renderSites(data);
    renderEvents(data);
    renderPaths(data);
    renderAgents(data);
    renderSlow(data);
    renderBanned(data);
    renderSorting();
    state.held = false;
    byId("la-held").setAttribute("aria-hidden", "true");
  }

  function render(force) {
    const data = state.data;
    if (!data) return;
    renderSummary(data);
    renderTimeline(data);
    fillSelect("la-host", (data.sites || []).map((row) => row.host).filter(Boolean).sort(), "All sites");
    fillSelect("la-country", data.countries || [], "All countries");
    if (!force && reading()) {
      state.held = true;
      byId("la-held").setAttribute("aria-hidden", "false");
      return;
    }
    renderTables(data);
  }

  // The answer that waited is drawn as soon as the reading stops.
  function catchUp() {
    if (state.held && state.data && !reading()) renderTables(state.data);
  }

  function bindReading() {
    const card = byId("la-tables-card");
    if (!card) return;
    card.addEventListener("pointerenter", (event) => {
      if (event.pointerType === "mouse") state.hovering = true;
    });
    card.addEventListener("pointerleave", () => {
      state.hovering = false;
      catchUp();
    });
    document.addEventListener("selectionchange", catchUp);
  }

  // The view in the address, so a link opens the same filters and window.
  function writeAddress() {
    try {
      const url = new URL(window.location.href);
      ["window", "ip", "host", "country", "status", "q", "agent", "blocked", "banned", "tab", "admin"]
        .forEach((name) => url.searchParams.delete(name));
      const query = core.viewQuery(Object.assign({}, filters(), {
        window: state.window, tab: state.tab, admin: state.admin,
        ip: byId("la-ip").value, q: byId("la-q").value,
        blocked: byId("la-blocked").checked, banned: byId("la-banned-only").checked,
      }));
      Object.keys(query).forEach((name) => url.searchParams.set(name, query[name]));
      if (url.toString() !== window.location.href) window.history.replaceState(null, "", url.toString());
    } catch (error) {
      /* the address stays as it was */
    }
  }

  function readAddress() {
    const view = core.viewFromQuery(window.location.search);
    if (view.window) state.window = view.window;
    if (view.tab) state.tab = view.tab;
    if (view.admin) state.admin = true;
    if (view.ip) byId("la-ip").value = view.ip;
    if (view.q) byId("la-q").value = view.q;
    if (view.agent) byId("la-agent").value = view.agent;
    if (view.status) byId("la-status").value = view.status;
    if (view.blocked) byId("la-blocked").checked = true;
    if (view.banned) byId("la-banned-only").checked = true;
    // A site or a country the data has not offered yet stays selectable.
    if (view.host) {
      fillSelect("la-host", [view.host], "All sites");
      byId("la-host").value = view.host;
    }
    if (view.country) {
      fillSelect("la-country", [view.country], "All countries");
      byId("la-country").value = view.country;
    }
  }

  /* ---------- actions ---------- */

  async function ban(ip) {
    if (!window.confirm(`${t("Ban address")} ${ip}?`)) return;
    const response = await fetch("/api/monitoring/live/ban", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken() },
      body: JSON.stringify({ ip }),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok || !payload.ok) {
      window.alert(t(payload.error || "The ban was not placed"));
      return;
    }
    // Banned, but it may not survive a restart of HAProxy: said, not hidden.
    if (payload.note) window.alert(t(payload.note));
    refresh(true);
  }

  async function forceBan(ip) {
    // Louder confirm than a plain ban: this also changes the allow list.
    if (!window.confirm(`${t("Remove from the allow list and ban")} ${ip}?`)) return;
    const response = await fetch("/api/monitoring/live/ban", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRFToken": csrfToken() },
      body: JSON.stringify({ ip, drop_allowlist: true }),
    });
    const payload = await response.json().catch(() => ({}));
    if (!response.ok || !payload.ok) {
      window.alert(t(payload.error || "The ban was not placed"));
      return;
    }
    // Banned, but it may not survive a restart of HAProxy: said, not hidden.
    if (payload.note) window.alert(t(payload.note));
    refresh(true);
  }

  async function unban(ip) {
    if (!window.confirm(`${t("Unban")} ${ip}?`)) return;
    const response = await fetch("/api/unban", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/x-www-form-urlencoded", "X-CSRFToken": csrfToken() },
      body: `ip=${encodeURIComponent(ip)}`,
    });
    if (!response.ok) window.alert(await response.text());
    refresh(true);
  }

  function applyNow() {
    save();
    writeAddress();
    refresh(true);
    schedule();
  }

  function bind() {
    byId("la-windows").addEventListener("click", (event) => {
      const button = event.target.closest("[data-window]");
      if (!button) return;
      state.window = Number(button.dataset.window);
      byId("la-window-custom").value = "";
      markWindow();
      applyNow();
    });
    byId("la-window-custom").addEventListener("change", (event) => {
      const seconds = core.customWindow(event.target.value);
      if (seconds !== null) {
        state.window = seconds;
        markWindow();
        applyNow();
      }
    });
    byId("la-refresh").addEventListener("change", (event) => {
      state.refresh = Number(event.target.value) || 5;
      applyNow();
    });
    byId("la-pause").addEventListener("click", () => {
      state.paused = !state.paused;
      byId("la-pause").textContent = t(state.paused ? "Resume updates" : "Pause updates");
      if (!state.paused) refresh();
      schedule();
    });
    ["la-host", "la-country", "la-status", "la-blocked", "la-banned-only"].forEach((id) => {
      byId(id).addEventListener("change", applyNow);
    });
    // A view preference rather than a filter: remembered, and kept by "Reset".
    const admin = byId("la-admin");
    if (admin) {
      admin.checked = Boolean(state.admin);
      admin.addEventListener("change", () => {
        state.admin = admin.checked;
        save();
        applyNow();
      });
    }
    bindTimeline();
    bindReading();
    ["la-ip", "la-q", "la-agent"].forEach((id) => {
      let pending = null;
      byId(id).addEventListener("input", () => {
        window.clearTimeout(pending);
        pending = window.setTimeout(applyNow, 500);
      });
    });
    byId("la-reset").addEventListener("click", () => {
      ["la-ip", "la-q", "la-agent"].forEach((id) => { byId(id).value = ""; });
      ["la-host", "la-country", "la-status"].forEach((id) => { byId(id).value = ""; });
      byId("la-blocked").checked = false;
      byId("la-banned-only").checked = false;
      applyNow();
    });
    byId("la-tabs").addEventListener("click", (event) => {
      const button = event.target.closest("[data-tab]");
      if (!button) return;
      state.tab = button.dataset.tab;
      markTab();
      save();
      writeAddress();
      if (state.held && state.data) renderTables(state.data);
      if (state.tab === "decisions" && decisions.pages <= 1) loadDecisions(false);
    });
    byId("la-decisions-kind").addEventListener("change", (event) => {
      decisions.kind = event.target.value;
      loadDecisions(false);
    });
    byId("la-decisions-more").addEventListener("click", () => loadDecisions(true));
    document.querySelectorAll("th[data-sort]").forEach((th) => {
      th.addEventListener("click", () => {
        const table = th.closest("[data-panel]").dataset.panel;
        state.sort[table] = core.sortAfterClick(state.sort[table], th.dataset.sort);
        save();
        // Asked for: drawn now, reading or not.
        render(true);
      });
    });
    document.addEventListener("click", (event) => {
      const ip = event.target.closest("[data-filter-ip]");
      if (ip) {
        byId("la-ip").value = ip.dataset.filterIp;
        applyNow();
        return;
      }
      const path = event.target.closest("[data-filter-q]");
      if (path) {
        byId("la-q").value = path.dataset.filterQ;
        applyNow();
        return;
      }
      const agent = event.target.closest("[data-filter-agent]");
      if (agent) {
        byId("la-agent").value = agent.dataset.filterAgent;
        applyNow();
        return;
      }
      const host = event.target.closest("[data-filter-host]");
      if (host) {
        fillSelect("la-host", [host.dataset.filterHost], "All sites");
        byId("la-host").value = host.dataset.filterHost;
        applyNow();
        return;
      }
      const banTarget = event.target.closest("[data-ban]");
      if (banTarget) {
        ban(banTarget.dataset.ban);
        return;
      }
      const forceBanTarget = event.target.closest("[data-force-ban]");
      if (forceBanTarget) {
        forceBan(forceBanTarget.dataset.forceBan);
        return;
      }
      const unbanTarget = event.target.closest("[data-unban]");
      if (unbanTarget) {
        unban(unbanTarget.dataset.unban);
        return;
      }
      // A request row opens its details; a link or button inside it does
      // what it says instead.
      const eventRow = event.target.closest("tr[data-event]");
      if (eventRow && !event.target.closest("a, button")) {
        state.expanded = state.expanded === eventRow.dataset.event ? null : eventRow.dataset.event;
        if (state.data) {
          renderEvents(state.data);
          renderSlow(state.data);
        }
      }
    });
  }

  function markWindow() {
    document.querySelectorAll("#la-windows [data-window]").forEach((button) => {
      button.setAttribute("aria-pressed", Number(button.dataset.window) === state.window ? "true" : "false");
    });
  }

  function markTab() {
    document.querySelectorAll("#la-tabs [data-tab]").forEach((button) => {
      button.setAttribute("aria-pressed", button.dataset.tab === state.tab ? "true" : "false");
    });
    document.querySelectorAll("[data-panel]").forEach((panel) => {
      panel.hidden = panel.dataset.panel !== state.tab;
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    load();
    byId("la-refresh").value = String(state.refresh);
    if (!core.isPresetWindow(state.window)) byId("la-window-custom").value = String(state.window);
    // An address in the address bar (?ip=...) is where the operator came from.
    // A link brings its own view: it wins over what this browser remembered.
    readAddress();
    if (!core.isPresetWindow(state.window)) byId("la-window-custom").value = String(state.window);
    markWindow();
    markTab();
    bind();
    refresh();
    if (state.tab === "decisions") loadDecisions(false);
    schedule();
  });
})();
