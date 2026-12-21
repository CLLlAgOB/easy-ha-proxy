/* dashboard.js -- the main page's logic */

const Dashboard = (() => {
  /* ─────────── internal state ─────────── */
  let auto = false, tblTimer = null, connTimer = null;

  // Ban reasons by HAProxy's codes (var(txn.ban_code) / gpt0)
  // 10 -> ERR_LIMIT_SITE
  // 20 -> ERR_LIMIT_OTHER
  // 30 -> RATE_LIMIT_SITE
  const BAN_REASON_LABELS = {
    10: 'Too many 4xx errors for the site (ERR_LIMIT_SITE)',
    20: 'Too many 4xx errors for other requests without SNI (ERR_LIMIT_OTHER)',
    30: 'Site request rate limit exceeded (RATE_LIMIT_SITE)',
    // 40 is the adaptive engine's own, and it is the one an operator is most
    // likely to question -- a ban placed by scoring rather than by a rule
    // they can point at in the configuration. Without a label here it showed
    // as a bare "40", which explains nothing and looks like a fault.
    40: 'Adaptive protection: scored as hostile (ADAPTIVE_BAN)',
    // The first step, answered with a page rather than cut off.
    41: 'Adaptive protection: first step, shown a page (ADAPTIVE_PAGE)'
  };


  /* ──────────── utilities ──────────── */
  function formatDuration(sec) {
    sec = +sec || 0;
    if (sec < 60) return `${sec} sec`;
    if (sec < 3600) return `${Math.floor(sec / 60)} min`;
    if (sec < 86400) return `${Math.floor(sec / 3600)} hr`;
    return `${Math.floor(sec / 86400)} days`;
  }
  function statusBox(cls, text) {
    const div = document.createElement('div');
    div.className = cls;
    div.textContent = String(text);
    return div;
  }

  function setStatusBox(el, cls, text) {
    if (el) el.replaceChildren(statusBox(cls, text));
  }

  function badgeNode(text, cls) {
    const span = document.createElement('span');
    span.className = `status-badge ${cls}`;
    span.textContent = String(text ?? '');
    return span;
  }

  function ipLinkNode(ip) {
    const text = String(ip ?? '');
    const a = document.createElement('a');
    a.href = `/ip/${encodeURIComponent(text)}`;
    a.target = '_blank';
    a.rel = 'noopener';
    a.className = 'ip-cell';
    a.textContent = text;
    return a;
  }

  function appendCountryCell(td, rawCountry) {
    const rawCc = String(rawCountry || '').toLowerCase();
    const cc = /^[a-z]{2}$/.test(rawCc) ? rawCc : '';
    const flagMarkup = window.countryFlagMarkup(cc);
    if (flagMarkup) {
      const tpl = document.createElement('template');
      tpl.innerHTML = flagMarkup;
      td.appendChild(tpl.content);
    }
    const span = document.createElement('span');
    span.className = 'country-code';
    span.textContent = cc.toUpperCase();
    td.appendChild(span);
  }

  function applyListFilter(containerId) {
    const input = document.querySelector(`[data-dashboard-filter="${containerId}"]`);
    const box = document.getElementById(containerId);
    if (!input || !box) return;
    const query = input.value.trim().toLowerCase();
    const rows = [...box.querySelectorAll('tbody > tr, .whitelist-items > li')];
    let shown = 0;
    rows.forEach(row => {
      const address = row.querySelector('.ip-cell, code');
      row.hidden = Boolean(query && !(address?.textContent || '').toLowerCase().includes(query));
      if (!row.hidden) shown++;
    });
    const result = document.querySelector(`[data-dashboard-filter-result="${containerId}"]`);
    if (result) {
      result.hidden = !query;
      result.textContent = typeof window.t === 'function'
        ? window.t('{shown} of {total} entries', {shown, total: rows.length})
        : `${shown} of ${rows.length} entries`;
    }
  }

  /* ───────────— render-helpers ─────────── */
  function renderTable(containerId, data, metaId = null) {
    const el = document.getElementById(containerId);
    if (!el) return;

    if (!data || !data.rows?.length) {
      setStatusBox(el, 'no-data', 'No data');
      if (metaId && document.getElementById(metaId)) {
        document.getElementById(metaId).textContent = '0 entries';
      }
      applyListFilter(containerId);
      return;
    }

    const headers = Array.isArray(data.headers) ? data.headers : [];

    // Find the TTL/Expires index by the header's name, rather than hard-coding i === 2
    const ttlIdx = headers.findIndex(h =>
      typeof h === 'string' && /ttl|expire|expires/i.test(h)
    );

    // For "Blocked IPs": sort by the TTL column (if found)
    if (containerId === 'ban' && Array.isArray(data?.rows) && ttlIdx >= 0) {
      data = Object.assign({}, data, {
        rows: data.rows.slice().sort((a, b) => {
          const av = Number(a?.[ttlIdx]) || 0;
          const bv = Number(b?.[ttlIdx]) || 0;
          // Longest time left first. This used to mean "newest first", when
          // every row carried the table's own countdown; adaptive bans now
          // show the engine's schedule instead, so the two are not the same.
          return bv - av;
        })
      });
    }

    // Metadata (used / size)
    if (metaId && data.meta && document.getElementById(metaId)) {
      const { used = 0, size = 0 } = data.meta;
      const pct = size ? Math.round((used / size) * 100) : 0;
      document.getElementById(metaId).textContent = `${used} from ${size} (${pct} %)`;
    }

    const table = document.createElement('table');
    table.className = 'data-table';
    const thead = document.createElement('thead');
    const headRow = document.createElement('tr');
    headers.forEach(h => {
      const th = document.createElement('th');
      th.textContent = String(h ?? '');
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    const scheduled = new Set(((containerId === 'ban' && data.meta && data.meta.expiry_from_schedule) || []).map(String));
    data.rows.forEach(r => {
      const tr = document.createElement('tr');
      r.forEach((cell, i) => {
        const td = document.createElement('td');
        // 1) The first column is an IP -> a link
        if (i === 0) {
          td.appendChild(ipLinkNode(cell));
        }
        // 2) Status in the ban table: draw a badge
        else if (containerId === 'ban' && i === 1) {
          td.appendChild(badgeNode(cell, cell === 'Blocked' ? 'status-blocked' : 'status-normal'));
        }
        // 4) The TTL/Expires column, made human-readable
        else if (ttlIdx >= 0 && i === ttlIdx) {
          const span = document.createElement('span');
          if (containerId === 'ban') {
            span.title = scheduled.has(String(r[0]))
              ? 'By the adaptive protection schedule'
              : 'Stick table lifetime';
          }
          span.textContent = formatDuration(cell);
          td.appendChild(span);
        }
        // 5) The ban reason (should a "Reason" column be added)
        else if (
          containerId === 'ban' &&
          typeof headers[i] === 'string' &&
          /reason/i.test(headers[i])
        ) {
          const num = Number(cell);
          const reason = !isNaN(num) && BAN_REASON_LABELS[num] ? BAN_REASON_LABELS[num] : String(cell ?? '');
          const span = document.createElement('span');
          span.className = 'dashboard-ban-reason';
          span.title = reason;
          span.textContent = reason;
          td.appendChild(span);
        }
        else {
          td.textContent = String(cell ?? '');
        }
        tr.appendChild(td);
      });
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    el.replaceChildren(table);
    applyListFilter(containerId);

    // For the ban table and the others: add flags by IP with one batch request
    if (Array.isArray(data?.rows) && typeof window.decorateFlags === 'function') {
      window.decorateFlags(containerId, data.rows, 0);
    }
  }


  // Adds flags to the IP column of ANY table
  window.decorateFlags = async function (containerId, rows, ipIndex = 0) {
    try {
      // Collect the addresses from the given column
      const ips = Array.from(new Set(
        rows.map(r => String(r?.[ipIndex] || '').trim())
      )).filter(Boolean);
      if (!ips.length) return;

      const resp = await fetch('/api/country-batch', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ ips })
      });
      const map = await resp.json();

      const tbody = document.querySelector(`#${containerId} table tbody`);
      if (!tbody) return;

      Array.from(tbody.querySelectorAll('tr')).forEach((tr, idx) => {
        const td = tr.children[ipIndex];
        if (!td) return;

        // find the IP as the link's or the cell's text
        const link = td.querySelector('a.ip-cell');
        const ip = link ? link.textContent.trim() : (rows[idx]?.[ipIndex] || '').toString().trim();
        if (!ip) return;

        // a flag already? do not add another
        if (td.querySelector('.country-flag')) return;

        const rawCc = String(map[ip] || '').toLowerCase();
        const cc = /^[a-z]{2}$/.test(rawCc) ? rawCc : '';
        const flag = window.countryFlagMarkup(cc);

        // Put the flag before the cell's content.
        // insertAdjacentHTML does not recreate the other nodes: rewriting
        // innerHTML cancelled flag images still loading
        // (NS_BINDING_ABORTED) when the tables refreshed.
        td.insertAdjacentHTML('afterbegin', flag);
      });
    } catch (e) {
      console.warn('decorateFlags:', e);
    }
  };


  // CONNECTIONS: just the IP, the country and the count
  function renderConnectionsAggregated(containerId, list, metaId, total) {
    const el = document.getElementById(containerId);
    if (!el) return;

    if (!list?.length) {
      setStatusBox(el, 'no-data', 'No active connections');
      if (metaId && document.getElementById(metaId)) {
        document.getElementById(metaId).textContent = `0 / ${total || 0}`;
      }
      return;
    }

    if (metaId && document.getElementById(metaId)) {
      document.getElementById(metaId).textContent = `${list.length} IP / ${total || 0} connections`;
    }

    const table = document.createElement('table');
    table.className = 'data-table';
    const thead = document.createElement('thead');
    const headRow = document.createElement('tr');
    ['IP', 'Country', 'Count'].forEach(label => {
      const th = document.createElement('th');
      th.textContent = label;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    list.forEach(c => {
      const tr = document.createElement('tr');
      const ipTd = document.createElement('td');
      const ipSpan = document.createElement('span');
      ipSpan.className = 'ip-cell';
      ipSpan.textContent = String(c.src_ip ?? '');
      ipTd.appendChild(ipSpan);

      const countryTd = document.createElement('td');
      appendCountryCell(countryTd, c.country);

      const countTd = document.createElement('td');
      countTd.textContent = String(c.count ?? '');

      tr.append(ipTd, countryTd, countTd);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    el.replaceChildren(table);
  }

  function renderAttackers(list, elId) {
    const el = document.getElementById(elId);
    if (!el) return;
    if (!list?.length) {
      setStatusBox(el, 'loading', 'No data');
      return;
    }
    const table = document.createElement('table');
    table.className = 'data-table';
    const thead = document.createElement('thead');
    const headRow = document.createElement('tr');
    ['IP', 'Country', 'Count'].forEach(label => {
      const th = document.createElement('th');
      th.textContent = label;
      headRow.appendChild(th);
    });
    thead.appendChild(headRow);
    table.appendChild(thead);

    const tbody = document.createElement('tbody');
    list.forEach(a => {
      const tr = document.createElement('tr');
      const ipTd = document.createElement('td');
      ipTd.appendChild(ipLinkNode(a.ip));

      const countryTd = document.createElement('td');
      appendCountryCell(countryTd, a.country);

      const countTd = document.createElement('td');
      countTd.textContent = String(a.count ?? '');

      tr.append(ipTd, countryTd, countTd);
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    el.replaceChildren(table);
  }

  function recordWord(n) {
    const abs = Math.abs(Number(n) || 0);
    const last = abs % 10;
    const lastTwo = abs % 100;
    if (last === 1 && lastTwo !== 11) return 'entry';
    if (last >= 2 && last <= 4 && (lastTwo < 12 || lastTwo > 14)) return 'entries';
    return 'entries';
  }

  function parseWhitelistEntries(raw) {
    return String(raw || '')
      .split(/\r?\n/)
      .map(line => line.trim())
      .filter(line => line && !line.startsWith('#'));
  }

  function renderWhitelistEntries(listId, metaId, raw, emptyText, kind) {
    const box = document.getElementById(listId);
    const meta = document.getElementById(metaId);
    if (!box) return [];

    const text = String(raw || '').trim();
    const isMessage = text.startsWith('(') && text.endsWith(')') && !text.includes('\n');
    const entries = isMessage ? [] : parseWhitelistEntries(text);

    if (meta) meta.textContent = `${entries.length} ${recordWord(entries.length)}`;

    if (isMessage) {
      setStatusBox(box, 'no-data', text);
      applyListFilter(listId);
      return entries;
    }

    if (!entries.length) {
      setStatusBox(box, 'no-data', emptyText);
      applyListFilter(listId);
      return entries;
    }

    const ul = document.createElement('ul');
    ul.className = 'whitelist-items';
    entries.forEach(entry => {
      const li = document.createElement('li');
      const code = document.createElement('code');
      code.textContent = String(entry);
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn whitelist-remove';
      btn.dataset.whitelistAction = 'remove';
      btn.dataset.whitelistKind = String(kind);
      btn.dataset.whitelistEntry = String(entry);
      btn.textContent = 'Delete';
      li.append(code, btn);
      ul.appendChild(li);
    });
    box.replaceChildren(ul);
    applyListFilter(listId);
    return entries;
  }

  function setText(id, text) {
    const el = document.getElementById(id);
    if (el) el.textContent = text;
  }

  async function loadWhitelists(manual = false) {
    const btn = document.getElementById('whitelists-refresh');
    const meta = document.getElementById('whitelists-meta');

    if (manual && btn) {
      btn.disabled = true;
      btn.textContent = 'Refreshing…';
    }
    if (meta) meta.textContent = 'Loading…';
    ['whitelist-geo-list', 'whitelist-global-list'].forEach(id => {
      setStatusBox(document.getElementById(id), 'loading', 'Loading…');
    });

    try {
      const r = await fetch('/api/whitelists');
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);

      setText('whitelist-geo-path', 'Path: ' + (j.geo_file_path || '—'));
      setText('whitelist-global-path', 'Path: ' + (j.global_file_path || '—'));
      setText('whitelist-geo-runtime', String(j.geo_runtime || '(no data)').trim() || '(empty)');
      setText('whitelist-global-runtime', String(j.global_runtime || '(no data)').trim() || '(empty)');

      const geoEntries = renderWhitelistEntries(
        'whitelist-geo-list',
        'whitelist-geo-meta',
        j.geo_file,
        'GEO allow list is empty',
        'geo'
      );
      const globalEntries = renderWhitelistEntries(
        'whitelist-global-list',
        'whitelist-global-meta',
        j.global_file,
        'GLOBAL allow list is empty',
        'global'
      );

      if (meta) {
        const total = geoEntries.length + globalEntries.length;
        meta.textContent = `Total ${total} ${recordWord(total)}: GEO ${geoEntries.length}, GLOBAL ${globalEntries.length}`;
      }
    } catch (e) {
      console.error(e);
      if (meta) meta.textContent = 'Error';
      ['whitelist-geo-list', 'whitelist-global-list'].forEach(id => {
        setStatusBox(document.getElementById(id), 'error', `Error: ${e.message}`);
        applyListFilter(id);
      });
      setText('whitelist-geo-runtime', 'ERROR: ' + e.message);
      setText('whitelist-global-runtime', 'ERROR: ' + e.message);
    } finally {
      if (manual && btn) {
        btn.disabled = false;
        btn.textContent = 'Refresh';
      }
    }
  }

  function whitelistEndpoint(kind) {
    return kind === 'global' ? '/api/whitelist-global' : '/api/whitelist';
  }

  function whitelistResultId(kind) {
    return kind === 'global' ? 'whitelist-global-result' : 'whitelist-result';
  }

  function whitelistInputId(kind) {
    return kind === 'global' ? 'whitelist-global-ip' : 'whitelist-ip';
  }

  async function submitWhitelistChange(kind, value, options = {}) {
    const res = document.getElementById(options.resultId || whitelistResultId(kind));
    const input = document.getElementById(options.inputId || whitelistInputId(kind));
    const button = options.button || null;
    const originalButtonText = button ? button.textContent : '';

    if (res) {
      res.textContent = options.pendingText || 'Sending…';
      res.className = 'result-message';
    }
    if (button) {
      button.disabled = true;
      button.textContent = options.buttonPendingText || originalButtonText;
    }

    try {
      const r = await fetch(whitelistEndpoint(kind), {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: `ip=${encodeURIComponent(value)}`
      });
      const txt = (await r.text()) || '';

      if (!r.ok) {
        if (res) {
          res.textContent = 'Error: ' + txt;
          res.className = 'result-message error';
        }
        return false;
      }

      if (res) {
        res.textContent = txt.trim() || 'OK';
        res.className = 'result-message success';
      }
      if (input && options.clearInput) input.value = '';

      loadWhitelists();
      setTimeout(loadWhitelists, 2000);
      setTimeout(loadTables, 2000);

      setTimeout(() => {
        if (res) {
          res.textContent = '';
          res.className = 'result-message';
        }
      }, 5000);
      return true;
    } catch (e) {
      if (res) {
        res.textContent = 'Network error: ' + e.message;
        res.className = 'result-message error';
      }
      return false;
    } finally {
      if (button) {
        button.disabled = false;
        button.textContent = originalButtonText;
      }
    }
  }

  /* ───────────— API ─────────── */
  async function loadTables(manual = false) {
    const btn = document.getElementById('refresh-btn');
    if (manual && btn) btn.classList.add('loading');

    try {
      const r = await fetch('/api/tables?view=bans');
      const j = await r.json();
      if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);

      renderTable('ban', j.ban, 'ban-meta');
      if (manual && btn) {
        btn.classList.remove('loading');
        btn.classList.add('success');
        setTimeout(() => btn.classList.remove('success'), 1500);
      }
    } catch (e) {
      console.error(e);
      ['ban'].forEach(id => {
        setStatusBox(document.getElementById(id), 'error', `Error: ${e.message}`);
        applyListFilter(id);
      });
      if (manual && btn) btn.classList.remove('loading', 'success');
    }
  }


  async function fetchConnections() {
    const box = document.getElementById('connections');
    setStatusBox(box, 'loading', 'Loading…');
    try {
      const r = await fetch('/api/connections');
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      renderConnectionsAggregated('connections', j.list || [], 'conn-meta', j.total);
    } catch (e) {
      console.error(e);
      const meta = document.getElementById('conn-meta');
      if (meta) meta.textContent = '';
      setStatusBox(box, 'error', `Error: ${e.message}`);
    }
  }

  async function fetchAttackers() {
    ['top-400', 'top-451'].forEach(id => {
      setStatusBox(document.getElementById(id), 'loading', 'Loading…');
    });
    try {
      const r = await fetch('/api/attackers');
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const j = await r.json();
      renderAttackers(j.code_400, 'top-400');
      renderAttackers(j.code_451, 'top-451');
    } catch (e) {
      console.error(e);
      ['top-400', 'top-451'].forEach(id => {
        setStatusBox(document.getElementById(id), 'error', `Error: ${e.message}`);
      });
    }
  }

  // ─────────── Authorized IPs (tbl_ip_auth) ───────────
  async function loadIpAuth(manual = false) {
    const containerId = 'ip-auth';
    const metaId = 'ip-auth-meta';

    const box = document.getElementById(containerId);
    if (!box) return;

    if (manual) {
      setStatusBox(box, 'loading', 'Loading…');
      const metaEl = document.getElementById(metaId);
      if (metaEl) metaEl.textContent = 'Loading…';
    }

    try {
      const r = await fetch('/api/ip_auth');
      if (!r.ok) throw new Error('HTTP ' + r.status);

      const j = await r.json();
      const rows = j.rows || [];
      const meta = j.meta || {};
      const headers = j.headers || ['IP', 'Flag', 'TTL (sec)'];

      // no table, or the feature is off
      if (meta.error === 'table_missing') {
        setStatusBox(box, 'no-data', 'The tbl_ip_auth table is missing or the feature is disabled.');
        const metaEl = document.getElementById(metaId);
        if (metaEl) metaEl.textContent = '0 entries';
        applyListFilter(containerId);
        return;
      }

      if (!rows.length) {
        setStatusBox(box, 'no-data', 'No active entries.');
        const metaEl = document.getElementById(metaId);
        if (metaEl) metaEl.textContent = '0 entries';
        applyListFilter(containerId);
        return;
      }

      // meta information at the top
      const metaEl = document.getElementById(metaId);
      if (metaEl) {
        const used = meta.used || rows.length;
        const size = meta.size || used;
        const pct = size ? Math.round((used / size) * 100) : 0;
        metaEl.textContent = `${used} from ${size} (${pct} %)`;
      }

      const table = document.createElement('table');
      table.className = 'data-table';
      const thead = document.createElement('thead');
      const headRow = document.createElement('tr');
      headers.forEach(h => {
        const th = document.createElement('th');
        th.textContent = String(h ?? '');
        headRow.appendChild(th);
      });
      const usersTh = document.createElement('th');
      usersTh.textContent = 'Users observed (last 24 hours)';
      headRow.appendChild(usersTh);
      thead.appendChild(headRow);
      table.appendChild(thead);

      const tbody = document.createElement('tbody');
      rows.forEach(rw => {
        const ip = String(rw[0] ?? '');
        const flagVal = rw[1] ?? '';
        const ttl = rw[2] ?? 0;

        const tr = document.createElement('tr');
        const ipTd = document.createElement('td');
        ipTd.appendChild(ipLinkNode(ip));

        const flagTd = document.createElement('td');
        flagTd.textContent = String(flagVal);

        const ttlTd = document.createElement('td');
        const ttlSpan = document.createElement('span');
        ttlSpan.textContent = formatDuration(ttl);
        ttlTd.appendChild(ttlSpan);

        const usersTd = document.createElement('td');
        usersTd.title = 'Confirmed users observed at this IP in the last 24 hours; a shared IP is not a user session';
        const users = ((j.users_by_ip || {})[ip] || []).map(entry => String(entry.username || '')).filter(Boolean);
        const usersSpan = document.createElement('span');
        if (users.length) {
          usersSpan.setAttribute('data-i18n-skip', '');
          usersSpan.setAttribute('translate', 'no');
          usersSpan.textContent = users.join(', ');
        } else {
          usersSpan.textContent = 'Username not yet observed';
        }
        usersTd.appendChild(usersSpan);

        tr.append(ipTd, flagTd, ttlTd, usersTd);
        tbody.appendChild(tr);
      });
      table.appendChild(tbody);
      box.replaceChildren(table);
      applyListFilter(containerId);

      // after rendering, add flags by IP if the function is available
      if (typeof window.decorateFlags === 'function') {
        window.decorateFlags(containerId, rows, 0);
      }
    } catch (e) {
      console.error(e);
      setStatusBox(box, 'error', `Error: ${e.message}`);
      applyListFilter(containerId);
      const metaEl = document.getElementById(metaId);
      if (metaEl) metaEl.textContent = 'Error';
    }
  }

  /* ─────────── forms ─────────── */
  function initForms() {
    const getEl = id => document.getElementById(id);

    // Unban
    const unbanForm = getEl('unban-form');
    if (unbanForm) {
      unbanForm.addEventListener('submit', async ev => {
        ev.preventDefault();
        const ip = getEl('ip').value.trim();
        const res = getEl('unban-result');
        if (!ip) return (res.textContent = 'Enter an IP address', res.className = 'error');

        res.textContent = 'Sending…'; res.className = '';
        try {
          const r = await fetch('/api/unban', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: `ip=${encodeURIComponent(ip)}`
          });
          const txt = await r.text();
          if (r.ok) {
            // A partial success says what did not happen.
            res.textContent = txt && txt !== 'OK' ? txt : 'Success!'; res.className = 'success';
            getEl('ip').value = '';
            loadTables();
          } else {
            res.textContent = 'Error: ' + txt; res.className = 'error';
          }
        } catch (e) {
          res.textContent = 'Network error: ' + e.message; res.className = 'error';
        }
      });
    }

    // GEO whitelist (toggle)
    const wlGeoForm = getEl('whitelist-form');
    if (wlGeoForm) {
      wlGeoForm.addEventListener('submit', async ev => {
        ev.preventDefault();
        const ip = getEl('whitelist-ip').value.trim();
        const res = getEl('whitelist-result');

        if (!ip) {
          res.textContent = 'Enter an IP address or network';
          res.className = 'result-message error';
          return;
        }

        await submitWhitelistChange('geo', ip, { clearInput: true });
      });
    }

    // The global allow-list (toggle)
    const wlGlobalForm = getEl('whitelist-global-form');
    if (wlGlobalForm) {
      wlGlobalForm.addEventListener('submit', async ev => {
        ev.preventDefault();
        const ip = getEl('whitelist-global-ip').value.trim();
        const res = getEl('whitelist-global-result');

        if (!ip) {
          res.textContent = 'Enter an IP address or network';
          res.className = 'result-message error';
          return;
        }

        await submitWhitelistChange('global', ip, { clearInput: true });
      });
    }

    const whitelistsPanel = getEl('whitelists-panel');
    if (whitelistsPanel) {
      whitelistsPanel.addEventListener('click', async ev => {
        const target = ev.target instanceof Element ? ev.target : ev.target.parentElement;
        const btn = target?.closest('[data-whitelist-action="remove"]');
        if (!btn) return;

        const kind = btn.dataset.whitelistKind || 'geo';
        const entry = btn.dataset.whitelistEntry || '';
        if (!entry) return;
        if (!window.confirm(`Delete ${entry} from whitelist?`)) return;

        await submitWhitelistChange(kind, entry, {
          button: btn,
          pendingText: 'Deleting…',
          buttonPendingText: 'Deleting…'
        });
      });
    }
  }

  /* ─────────── auto-refresh ─────────── */
  function startAuto() {
    if (!tblTimer) tblTimer = setInterval(() => loadTables(false), 5000);
    if (!connTimer) connTimer = setInterval(fetchConnections, 10000);
  }
  function stopAuto() {
    clearInterval(tblTimer); tblTimer = null;
    clearInterval(connTimer); connTimer = null;
  }

  /* ─────────── start-up ─────────── */
  function init() {
    document.querySelectorAll('[data-dashboard-filter]').forEach(input => {
      input.addEventListener('input', () => applyListFilter(input.dataset.dashboardFilter));
    });
    loadTables();
    fetchAttackers();
    fetchConnections();
    loadIpAuth();   // <- load the authorised addresses at start
    loadWhitelists();
    initForms();

    const autoBtn = document.getElementById('auto-btn');
    if (autoBtn) {
      autoBtn.onclick = () => {
        auto = !auto;
        auto ? startAuto() : stopAuto();
        autoBtn.textContent = `Auto-refresh: ${auto ? 'on' : 'off'}`;
      };
    }
    const ipAuthBtn = document.getElementById('ip-auth-refresh');
    if (ipAuthBtn) {
      ipAuthBtn.onclick = () => loadIpAuth(true);
    }
    const whitelistsBtn = document.getElementById('whitelists-refresh');
    if (whitelistsBtn) {
      whitelistsBtn.onclick = () => loadWhitelists(true);
    }

    // Replaces inline onclick="Dashboard.x()" so the CSP can drop
    // 'unsafe-inline' from script-src.
    const actions = {
      manualRefresh: () => { loadTables(true); loadWhitelists(true); },
      fetchAttackers,
      fetchConnections
    };
    document.querySelectorAll('[data-dashboard-action]').forEach((button) => {
      const handler = actions[button.dataset.dashboardAction];
      if (handler) button.addEventListener('click', () => handler());
    });
  }
  return {
    init,
    manualRefresh: () => {
      loadTables(true);
      loadWhitelists(true);
    },
    fetchAttackers,
    fetchConnections
  };
})();

document.addEventListener('DOMContentLoaded', Dashboard.init);
