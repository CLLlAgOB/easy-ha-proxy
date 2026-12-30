/* Alerts: the page where an alert can be dealt with.
 *
 * An alert says what is wrong; this says where to go to put it right: the
 * certificate list for a certificate, the reboot card for a pending reboot,
 * the site itself for a site that is down. The header opens that page when
 * one alert is open, and every row of the alerts page offers it. An alert
 * with no such page has no link, and the alerts page stays the way in.
 * Nothing here touches the DOM or the network, so the same file is loaded
 * by the pages and by the tests in .tests/js/. Labels are English catalogue
 * keys: the page translates them.
 */
(function (root, factory) {
  "use strict";
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.EasyHaProxyAlertLinks = api;
  }
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;

  // Pages that need nothing from the alert.
  const PAGES = {
    certificates: {href: "/haproxy/certs", label: "Open certificates"},
    updates: {href: "/system/updates/", label: "Open updates"},
    reboot: {href: "/system/updates/#updates-reboot-card", label: "Open server reboot"},
    osSecurity: {href: "/system/os-security/", label: "Open OS security updates"},
    restarts: {href: "/system/os-security/#oss-restarts-policy", label: "Open service restarts"},
    backups: {href: "/system/backups/", label: "Open backups"},
    ssh: {href: "/system/ssh-security/", label: "Open SSH protection"},
    config: {href: "/haproxy/config", label: "Open the HAProxy configuration"},
    udp: {href: "/haproxy/udp", label: "Open UDP forwards"},
    mail: {href: "/haproxy/mail", label: "Open mail settings"},
    health: {href: "/system/health", label: "Open service status"},
    monitoring: {href: "/monitoring", label: "Open monitoring"},
    adaptive: {href: "/security/adaptive", label: "Open adaptive protection"},
    detection: {href: "/security/detection-rules", label: "Open detection rules"}
  };

  const BY_RULE = {
    "certificate.expiring": "certificates",
    "certificate.renewal_failed": "certificates",
    "update.failed": "updates",
    "update.available": "updates",
    "os.security_updates": "osSecurity",
    "os.security_check_failed": "osSecurity",
    "os.security_stalled": "osSecurity",
    "backup.failed": "backups",
    "backup.space_low": "backups",
    "restore.failed": "backups",
    "ssh.protection_lost": "ssh",
    "ssh.ban_burst": "ssh",
    "config.apply_failed": "config",
    "udp.failover": "udp",
    "udp.unresolved": "udp",
    "mail.delivery_failed": "mail",
    "authelia.unavailable": "health",
    "alerts.database": "health",
    "monitoring.storage": "monitoring",
    "monitoring.paused": "monitoring",
    "security.burst": "adaptive",
    "security.engine_failing": "adaptive",
    "security.database_reset": "adaptive",
    "security.settings_unreadable": "detection",
    "security.weekly_summary": "adaptive",
    "security.hostile_ip": "adaptive"
  };

  // The panel's paths only a superadmin may open (superadminPrefixes in
  // go/panel/internal/security/security.go; a test keeps the two equal).
  // Every admin sees the alerts, so a link there would be a 403 for most.
  const SUPERADMIN_PREFIXES = [
    "/haproxy",
    "/api/haproxy/",
    "/authelia",
    "/system/backups",
    "/system/updates",
    "/system/os-security",
    "/system/ssh-security",
    "/system/schedule"
  ];

  function superadminOnly(href) {
    const path = String(href).split(/[?#]/)[0];
    return SUPERADMIN_PREFIXES.some((prefix) => path.startsWith(prefix));
  }

  function text(value) {
    return String(value == null ? "" : value).trim();
  }

  // The page for one alert, or null. `entry` is an alert as the alert service
  // reports it (rule, subject, summary); `uiMode` is "simple" or "advanced";
  // `role` is "superadmin" or anything else. A page the role cannot open is
  // no link: the alerts page stays the way in.
  function linkFor(entry, uiMode, role) {
    const link = pageFor(entry, uiMode);
    if (link && role !== "superadmin" && superadminOnly(link.href)) return null;
    return link;
  }

  function pageFor(entry, uiMode) {
    const rule = text(entry && entry.rule);
    const subject = text(entry && entry.subject);
    if (!rule) return null;
    if (rule === "site.down" && subject) {
      const name = encodeURIComponent(subject);
      return uiMode === "simple"
        ? {href: `/haproxy/simple/sites/${name}`, label: "Open the site"}
        : {href: `/haproxy/sites/${name}/edit`, label: "Open the site"};
    }
    // The subject of these is the HAProxy backend: its charts show when and how.
    if ((rule === "http.error_ratio" || rule === "response.slow") && subject) {
      return {href: `/monitoring?site=${encodeURIComponent(subject)}`, label: "Open the backend's charts"};
    }
    if (rule === "security.hostile_ip" && IPV4.test(subject)) {
      return {href: `/monitoring/live?ip=${encodeURIComponent(subject)}&window=3600`, label: "What this address is doing now"};
    }
    // One rule covers two fixes: the reboot is on the updates page, a service
    // restart on the OS security page. The daemon's summary says which.
    if (rule === "os.security_restart") {
      return {...(/reboot/i.test(text(entry.summary)) ? PAGES.reboot : PAGES.restarts)};
    }
    const page = BY_RULE[rule];
    return page ? {...PAGES[page]} : null;
  }

  // Where the header goes: straight to the fix when every open alert is
  // fixed on the same page (one alert, or three certificates), the alerts
  // page otherwise. The header gets only the first few alerts, so it must
  // have them all before it can say they share a page.
  function headerLink(payload, uiMode, role) {
    const items = (payload && payload.items) || [];
    const total = Number(payload && payload.total) || 0;
    if (!total || items.length !== total) return null;
    const links = items.map((item) => linkFor(item, uiMode, role));
    if (links.some((link) => !link)) return null;
    const first = links[0];
    // Different pages, or one page per object (two sites down): the alerts page lists them all.
    return links.every((link) => link.href === first.href) ? first : null;
  }

  function labels() {
    const all = new Set(Object.values(PAGES).map((page) => page.label));
    ["Open the site", "Open the backend's charts", "What this address is doing now"].forEach((label) => all.add(label));
    return Array.from(all);
  }

  return {linkFor, headerLink, labels, SUPERADMIN_PREFIXES};
});
