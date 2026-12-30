/* Alerts: what the gateway's daemons say, in the language of the panel.
 *
 * A daemon writes a finished English sentence, often with a name or a number
 * in it. The general translator would replace the words it knows one by one,
 * so a sentence is matched here as a whole: it is shown translated, or as it
 * was written. Nothing here touches the DOM or the network, so the same file
 * is loaded by the pages and by the tests in .tests/js/.
 */
(function (root, factory) {
  "use strict";
  const api = factory(root);
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  } else {
    root.EasyHaProxyAlertText = api;
  }
})(typeof self !== "undefined" ? self : this, function (root) {
  "use strict";

  // Catalogue keys; {name} is any text, {name:n} a whole number.
  const SENTENCES = [
    "Site {site} is ok",
    "Site {site} is down",
    "Site {site} is degraded",
    "{site}: {percent:n}% of responses were server errors",
    "{site}: server errors back below the threshold",
    "{site}: responses take {ms:n} ms on average",
    "{site}: response time back below the threshold",
    "{site}: slow-response alerts are off for this site",
    "UDP forward {name} runs on its backup backend",
    "UDP forward {name} works through its main backend again",
    "UDP forward {name} is not running: its backend name {host} does not resolve",
    "UDP forward {name} is running: its backend name resolves",
    "The certificate for {domain} expires in {days:n} days",
    "The certificate for {domain} expired {days:n} days ago",
    "Certificate issuance failed for {domain}",
    "The {job} job failed",
    "Scheduled backup failed ({reason})",
    "Mail cannot be delivered: {count:n} message(s) waiting, the oldest for {minutes:n} min",
    "Adaptive protection keeps failing: {error}",
    "No exception, rule mode, site rule or profile is in use ({error}). The stored settings are kept until you start over on the Detection rules page.",
    "Saved entries that are not in use ({count:n}): {list}",
    "Adaptive protection banned {ip} for {seconds:n}s",
    "Adaptive protection banned {count:n} addresses in {days:n} days",
    "Adaptive protection banned nobody in {days:n} days",
    "{count:n} addresses banned in the last {minutes:n} minutes",
    "more than {count:n} notifications in {minutes:n} minutes"
  ].map((source) => {
    const names = [];
    const pattern = source.split(/(\{\w+(?::n)?\})/).map((part) => {
      const slot = /^\{(\w+)(:n)?\}$/.exec(part);
      if (!slot) return part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      names.push(slot[1]);
      return slot[2] ? "(-?\\d+)" : "(.+?)";
    }).join("");
    return {key: source.replace(/:n\}/g, "}"), names, pattern: new RegExp(`^${pattern}$`, "s")};
  });

  const UPDATES = "Software updates are available: ";

  function has(messages, key) {
    return Object.prototype.hasOwnProperty.call(messages, key);
  }

  function fill(template, values) {
    return template.replace(/\{(\w+)\}/g, (match, name) => (name in values ? values[name] : match));
  }

  // One entry of the list of updates, or null when it is not known.
  function updateName(name, messages) {
    if (has(messages, name)) return messages[name];
    if (/^HAProxy \S+ → \S+$/.test(name)) return name;
    const counted = /^(.+) \((\d+)\)$/.exec(name);
    return counted && has(messages, counted[1]) ? `${messages[counted[1]]} (${counted[2]})` : null;
  }

  function text(value, catalogue) {
    const said = String(value == null ? "" : value);
    const messages = catalogue || (root.HAPROXY_ADMIN_I18N && root.HAPROXY_ADMIN_I18N.messages) || {};
    if (has(messages, said)) return messages[said];
    if (said.startsWith("muted until ") && has(messages, "Muted until")) {
      return `${messages["Muted until"]} ${said.slice("muted until ".length)}`;
    }
    if (said.startsWith(UPDATES) && has(messages, `${UPDATES}{list}`)) {
      const names = said.slice(UPDATES.length).split(", ").map((name) => updateName(name, messages));
      return names.includes(null) ? said : fill(messages[`${UPDATES}{list}`], {list: names.join(", ")});
    }
    for (const sentence of SENTENCES) {
      if (!has(messages, sentence.key)) continue;
      const found = sentence.pattern.exec(said);
      if (!found) continue;
      const values = {};
      sentence.names.forEach((name, index) => { values[name] = found[index + 1]; });
      return fill(messages[sentence.key], values);
    }
    return said;
  }

  return {text, sentences: SENTENCES.map((sentence) => sentence.key)};
});
