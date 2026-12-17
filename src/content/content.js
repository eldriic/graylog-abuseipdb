/**
 * Content script, registered only on the sites the user authorized (Graylog or
 * any tool showing results in tables / definition lists).
 *
 * Finds the IPs of result tables and expanded messages — in every field
 * whose values are all IP addresses (automatic detection, default), in every
 * field including IPs inside text ("all IPs"), or in the listed fields only —
 * adds an AbuseIPDB badge next to each IP and highlights table rows whose
 * score reaches the alert threshold. With the "hash badges" option, it also
 * adds a VirusTotal badge next to every file hash of the page (EDR consoles).
 */
(() => {
  // Injected again when a site is authorized while its tab is already open.
  if (globalThis.__abipdbContent) return;
  globalThis.__abipdbContent = true;

  // Decorated cell: space-separated IPs it holds. Each badge carries its own
  // data-ip, and data-score or data-error once its lookup is done.
  const IP_ATTR = "data-abipdb";
  const ALERT_ROW_CLASS = "abipdb-alert-row";
  // Element holding hashes: space-separated hashes badged in it.
  const HASH_ATTR = "data-vigie-hashes";
  // Distinct hashes badged per page, to spare the VirusTotal quota.
  const MAX_HASH_BADGES = 30;
  const SKIPPED_TAGS = new Set(["SCRIPT", "STYLE", "NOSCRIPT", "TEXTAREA", "INPUT", "SELECT", "OPTION", "CODE", "PRE", "SVG"]);

  let fieldLabels = [];
  let fieldKeys = new Set();
  let excludedLabels = [];
  let excludedKeys = new Set();
  let autoDetect = Settings.DEFAULTS.autoDetect;
  let allIps = Settings.DEFAULTS.allIps;
  let alertThreshold = Settings.DEFAULTS.alertThreshold;
  let hashBadges = Settings.DEFAULTS.hashBadges;

  const normalize = (el) => el.textContent.replace(/\s+/g, " ").trim().toLowerCase();
  const isAlert = (score) => alertThreshold > 0 && score >= alertThreshold;

  /** Visual column index of a cell, accounting for colspan of previous cells. */
  function visualIndex(cell) {
    let idx = 0;
    for (let c = cell.previousElementSibling; c; c = c.previousElementSibling) idx += c.colSpan || 1;
    return idx;
  }

  function cellAtVisualIndex(row, target) {
    let idx = 0;
    for (const c of row.cells) {
      const span = c.colSpan || 1;
      if (target >= idx && target < idx + span) return c;
      idx += span;
    }
    return null;
  }

  /** Text that is exactly one IP address (an IP within a sentence does not count). */
  const isIpOnly = (text) => IpUtils.isValid(text.trim());

  /** Whether a field can be analyzed at all, before looking at its values. */
  function isCandidate(name) {
    if (!autoDetect && !allIps) return fieldKeys.has(name);
    // Graylog's internal gl2_* metadata (e.g. gl2_remote_ip, the log sender) is left out.
    return !excludedKeys.has(name) && !name.startsWith("gl2_");
  }

  /**
   * Listed fields, and every field in "all IPs" mode, are analyzed whatever
   * their values. With automatic detection, a field qualifies when all its
   * non-empty values are IP addresses (aggregations leave grouped cells empty).
   */
  function isIpField(name, valueCells) {
    if (!isCandidate(name)) return false;
    if (allIps || !autoDetect) return true;
    const values = valueCells.map((c) => cellText(c).trim()).filter(Boolean);
    return values.length > 0 && values.every(isIpOnly);
  }

  /** Aggregation widgets and message tables: column under a matching <th>. */
  function scanTables(retryErrors) {
    for (const th of document.querySelectorAll("th")) {
      const name = normalize(th);
      if (!isCandidate(name)) continue;
      const table = th.closest("table");
      if (!table) continue;
      const col = visualIndex(th);
      const cells = [];
      for (const tbody of table.tBodies) {
        for (const row of tbody.rows) {
          const cell = cellAtVisualIndex(row, col);
          // A cell spanning columns is not a field value (e.g. an expanded message).
          if (cell && (cell.colSpan || 1) === 1) cells.push(cell);
        }
      }
      if (isIpField(name, cells)) {
        cells.forEach((cell) => decorate(cell, retryErrors));
      }
    }
  }

  /** Expanded message view: <dt>field</dt><dd>value</dd>. */
  function scanDefinitionLists(retryErrors) {
    for (const dt of document.querySelectorAll("dt")) {
      const dd = dt.nextElementSibling;
      if (dd?.tagName !== "DD") continue;
      const name = normalize(dt);
      if (isIpField(name, [dd])) decorate(dd, retryErrors);
    }
  }

  /** Text of a cell without the badge we added (its score would corrupt the IP). */
  function cellText(cell) {
    const walker = document.createTreeWalker(cell, NodeFilter.SHOW_TEXT, {
      acceptNode: (node) =>
        node.parentElement.closest(".abipdb-badge") ? NodeFilter.FILTER_REJECT : NodeFilter.FILTER_ACCEPT,
    });
    let text = "";
    while (walker.nextNode()) text += walker.currentNode.nodeValue;
    return text;
  }

  /** Table row of a decorated table cell (not of a message detail nested in a row). */
  const rowOf = (cell) => (cell.tagName === "TD" ? cell.parentElement : null);

  /** A row is flagged when any of its badges reaches the threshold. */
  function updateRowAlert(row) {
    if (!row) return;
    const alert = [...row.querySelectorAll(".abipdb-badge[data-score]")].some((b) => isAlert(Number(b.dataset.score)));
    row.classList.toggle(ALERT_ROW_CLASS, alert);
  }

  function undecorate(cell) {
    cell.querySelectorAll(".abipdb-badge").forEach((b) => b.remove());
    cell.removeAttribute(IP_ATTR);
    updateRowAlert(rowOf(cell));
  }

  /**
   * IPs of a cell: the first one in a listed or detected field, every one in
   * "all IPs" mode (a message may name several addresses).
   */
  function cellIps(cell) {
    const text = cellText(cell);
    return allIps ? IpUtils.findAll(text) : [IpUtils.find(text)].filter(Boolean);
  }

  function decorate(cell, retryErrors = false) {
    const ips = cellIps(cell);
    if (!ips.length) {
      if (cell.hasAttribute(IP_ATTR)) undecorate(cell);
      return;
    }
    // React may re-render the cell with other IPs; redo only if they changed,
    // or to retry a failed lookup when explicitly asked (popup refresh).
    const signature = ips.join(" ");
    const failed = cell.querySelector(".abipdb-badge[data-error]") !== null;
    if (cell.getAttribute(IP_ATTR) === signature && !(retryErrors && failed)) return;
    undecorate(cell);
    cell.setAttribute(IP_ATTR, signature);
    // Several badges in one cell are labelled with their IP.
    for (const ip of ips) cell.appendChild(createBadge(cell, signature, ip, ips.length > 1));
  }

  function createBadge(cell, signature, ip, labelled) {
    const badge = document.createElement("span");
    badge.dataset.ip = ip;
    const prefix = labelled ? `${ip} · ` : "";

    if (IpUtils.isPrivate(ip)) {
      badge.className = "abipdb-badge abipdb-private";
      badge.textContent = `${prefix}privée`;
      badge.title = "Adresse privée ou réservée : non envoyée à AbuseIPDB";
      return badge;
    }

    badge.className = "abipdb-badge abipdb-loading";
    badge.textContent = `${prefix}…`;

    ext.runtime.sendMessage({ type: "lookup", ip }).then((res) => {
      // The cell may have been re-rendered with other IPs in the meantime.
      if (!badge.isConnected || cell.getAttribute(IP_ATTR) !== signature) return;
      if (res?.ok && res.data.known) {
        renderKnown(badge, res.data.known, prefix);
      } else if (res?.ok) {
        badge.dataset.score = res.data.score;
        renderBadge(badge, res.data, prefix);
        updateRowAlert(rowOf(cell));
        reportAlerts();
      } else {
        badge.dataset.error = "";
        const quota = res?.code === "quota";
        badge.className = `abipdb-badge ${quota ? "abipdb-paused" : "abipdb-error"}`;
        badge.textContent = `${prefix}${quota ? "quota" : "erreur"}`;
        badge.title = res?.error || "Erreur inconnue";
      }
    });
    return badge;
  }

  function renderBadge(badge, d, prefix) {
    badge.className = `abipdb-badge abipdb-${IpUtils.level(d.score)}`;
    const place = [d.city, d.countryCode].filter(Boolean).join(", ");
    badge.textContent = `${prefix}${d.score}%${place ? ` · ${place}` : ""}${d.isTor ? " · TOR" : ""}`;
    badge.appendChild(buildTooltip(d));

    // Prevent Graylog's value-actions menu from opening when clicking the badge.
    badge.addEventListener("click", (e) => e.stopPropagation());
  }

  /** Known indicator (settings list): no score, never an alert. */
  function renderKnown(badge, note, prefix) {
    badge.className = "abipdb-badge abipdb-known";
    badge.textContent = `${prefix}connu`;
    badge.title = `Indicateur connu : ${note}`;
  }

  function buildTooltip(d) {
    const rows = [
      ["Score", `${d.score}% (${d.totalReports} signalements, ${d.distinctUsers} sources)`],
      ["Pays", d.countryName && `${d.countryName} (${d.countryCode})`],
      ["Région", d.region],
      ["Ville", d.city],
      ["ISP", d.isp],
      ["Org / ASN", [d.org, d.asn && `AS${d.asn}`].filter(Boolean).join(" · ")],
      ["Domaine", d.domain],
      ["Usage", d.usageType],
      ["Tor", d.isTor ? "Oui" : "Non"],
      ["Whitelist", d.isWhitelisted ? "Oui" : "Non"],
      ["Dernier signalement", d.lastReportedAt ? new Date(d.lastReportedAt).toLocaleString() : "—"],
    ];

    const tip = document.createElement("div");
    tip.className = "abipdb-tooltip";

    const title = document.createElement("div");
    title.className = "abipdb-tooltip-title";
    title.textContent = d.ip;
    tip.appendChild(title);

    for (const [label, value] of rows) {
      if (!value) continue;
      const line = document.createElement("div");
      const key = document.createElement("b");
      key.textContent = `${label} : `;
      line.append(key, String(value));
      tip.appendChild(line);
    }

    const links = document.createElement("div");
    links.className = "abipdb-tooltip-links";
    for (const [text, href] of [
      ["AbuseIPDB ↗", Ioc.links.abuseIp(d.ip)],
      ["VirusTotal ↗", Ioc.links.vtIp(d.ip)],
    ]) {
      const link = document.createElement("a");
      link.href = href;
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = text;
      links.appendChild(link);
    }
    tip.appendChild(links);
    return tip;
  }

  // Tooltips are `position: fixed` so `overflow: hidden` cells cannot clip them;
  // place the hovered one under its badge, or above it near the bottom of the
  // window (delegated, survives re-renders).
  document.addEventListener("mouseover", (e) => {
    const badge = e.target.closest?.(".abipdb-badge");
    const tip = badge?.querySelector(".abipdb-tooltip");
    if (!tip) return;
    const gap = 4;
    const r = badge.getBoundingClientRect();
    const { offsetWidth: width, offsetHeight: height } = tip;
    const fitsBelow = r.bottom + gap + height <= window.innerHeight;
    tip.style.left = `${Math.max(gap, Math.min(r.left, window.innerWidth - width - gap))}px`;
    tip.style.top = `${fitsBelow || r.top - gap - height < 0 ? r.bottom + gap : r.top - gap - height}px`;
  });

  /* ------------------------------------------------------------------------ */
  /* Hash badges                                                              */
  /* ------------------------------------------------------------------------ */

  /** Elements whose own text (not their children's) contains a hash. */
  function hashElements() {
    const found = new Map();
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        const parent = node.parentElement;
        if (!parent || SKIPPED_TAGS.has(parent.tagName) || parent.closest(".abipdb-badge, [contenteditable=true]")) {
          return NodeFilter.FILTER_REJECT;
        }
        return node.nodeValue.length >= 32 ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP;
      },
    });
    while (walker.nextNode()) {
      const hashes = Ioc.findHashes(walker.currentNode.nodeValue);
      if (!hashes.length) continue;
      const el = walker.currentNode.parentElement;
      found.set(el, [...new Set([...(found.get(el) ?? []), ...hashes])]);
    }
    return found;
  }

  function scanHashes() {
    if (!hashBadges) return;
    const badged = new Set(
      [...document.querySelectorAll(`[${HASH_ATTR}]`)].flatMap((el) => el.getAttribute(HASH_ATTR).split(" ")),
    );
    for (const [el, hashes] of hashElements()) {
      const signature = hashes.join(" ");
      if (el.getAttribute(HASH_ATTR) === signature) continue;
      el.querySelectorAll(":scope > .vigie-hash-badge").forEach((b) => b.remove());
      const allowed = hashes.filter((h) => badged.has(h) || badged.size < MAX_HASH_BADGES);
      if (!allowed.length) continue;
      allowed.forEach((h) => badged.add(h));
      el.setAttribute(HASH_ATTR, signature);
      for (const hash of allowed) el.appendChild(createHashBadge(el, signature, hash, hashes.length > 1));
    }
  }

  function removeHashBadges() {
    document.querySelectorAll(".vigie-hash-badge").forEach((b) => b.remove());
    document.querySelectorAll(`[${HASH_ATTR}]`).forEach((el) => el.removeAttribute(HASH_ATTR));
  }

  function createHashBadge(el, signature, hash, labelled) {
    const badge = document.createElement("span");
    badge.className = "abipdb-badge vigie-hash-badge abipdb-loading";
    badge.dataset.hash = hash;
    const prefix = labelled ? `${hash.slice(0, 8)}… · ` : "";
    badge.textContent = `${prefix}VT …`;
    badge.addEventListener("click", (e) => e.stopPropagation());

    ext.runtime.sendMessage({ type: "vtLookup", kind: "hash", value: hash }).then((res) => {
      if (!badge.isConnected || el.getAttribute(HASH_ATTR) !== signature) return;
      const d = res?.ok ? res.data : null;
      if (d?.known) return renderKnown(badge, d.known, prefix);
      if (!d) {
        const quota = res?.code === "quota" || res?.code === "nokey";
        badge.className = `abipdb-badge vigie-hash-badge ${quota ? "abipdb-paused" : "abipdb-error"}`;
        badge.textContent = `${prefix}VT ${res?.code === "nokey" ? "sans clé" : quota ? "quota" : "erreur"}`;
        badge.title = res?.error || "Erreur inconnue";
        return;
      }
      const level = d.found ? Ioc.vtLevel(d) : "private";
      badge.className = `abipdb-badge vigie-hash-badge abipdb-${level}`;
      if (level === "high") badge.dataset.alert = "";
      badge.textContent = d.found
        ? `${prefix}VT ${d.malicious}/${d.engines}${d.threat ? ` · ${d.threat}` : ""}`
        : `${prefix}VT inconnu`;
      badge.appendChild(buildHashTooltip(d));
      reportAlerts();
    });
    return badge;
  }

  function buildHashTooltip(d) {
    const tip = document.createElement("div");
    tip.className = "abipdb-tooltip";
    const title = document.createElement("div");
    title.className = "abipdb-tooltip-title";
    title.textContent = d.hash ?? d.value;
    tip.appendChild(title);
    const rows = d.found
      ? [
          ["Détections", `${d.malicious} malveillants, ${d.suspicious} suspects sur ${d.engines} moteurs`],
          ["Menace", d.threat],
          ["Nom", d.name],
          ["Type", d.fileType],
          ["Signataire", d.signer],
          ["1re soumission", d.firstSeen && new Date(d.firstSeen).toLocaleString()],
        ]
      : [["Info", "Inconnu de VirusTotal (jamais soumis)"]];
    for (const [label, value] of rows) {
      if (!value) continue;
      const line = document.createElement("div");
      const key = document.createElement("b");
      key.textContent = `${label} : `;
      line.append(key, String(value));
      tip.appendChild(line);
    }
    const links = document.createElement("div");
    links.className = "abipdb-tooltip-links";
    const link = document.createElement("a");
    link.href = Ioc.links.vtFile(d.hash ?? d.value);
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = "VirusTotal ↗";
    links.appendChild(link);
    tip.appendChild(links);
    return tip;
  }

  /** Distinct IPs whose score reaches the alert threshold, plus hashes detected by 10+ engines. */
  let reportedAlerts = 0;

  function reportAlerts() {
    const alerts = new Set();
    for (const badge of document.querySelectorAll(".abipdb-badge[data-score]")) {
      if (isAlert(Number(badge.dataset.score))) alerts.add(badge.dataset.ip);
    }
    for (const badge of document.querySelectorAll(".vigie-hash-badge[data-alert]")) alerts.add(badge.dataset.hash);
    if (alerts.size === reportedAlerts) return;
    reportedAlerts = alerts.size;
    ext.runtime.sendMessage({ type: "pageStats", alerts: alerts.size }).catch(() => {});
  }

  function refreshAlerts() {
    const rows = new Set(document.querySelectorAll(`tr.${ALERT_ROW_CLASS}`));
    for (const cell of document.querySelectorAll(`td[${IP_ATTR}]`)) rows.add(cell.parentElement);
    rows.forEach(updateRowAlert);
    reportAlerts();
  }

  function scan({ retryErrors = false } = {}) {
    scanTables(retryErrors);
    scanDefinitionLists(retryErrors);
    scanHashes();
    reportAlerts();
  }

  /** Field selection settings (fieldName, excludedFields, autoDetect, allIps). */
  function setSelection(s) {
    fieldLabels = Settings.fields(s.fieldName);
    if (!fieldLabels.length) fieldLabels = Settings.fields(Settings.DEFAULTS.fieldName);
    fieldKeys = new Set(fieldLabels.map((f) => f.toLowerCase()));
    excludedLabels = Settings.fields(s.excludedFields);
    excludedKeys = new Set(excludedLabels.map((f) => f.toLowerCase()));
    autoDetect = s.autoDetect;
    allIps = s.allIps;
  }

  const ready = Settings.load().then((s) => {
    setSelection(s);
    alertThreshold = s.alertThreshold;
    hashBadges = s.hashBadges && Boolean(s.vtApiKey);
  });

  // The popup asks which IPs of the fields are currently shown on the page.
  ext.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (msg?.type !== "getPageIps") return false;
    ready.then(() => {
      if (msg.rescan) scan({ retryErrors: true });
      const ips = [...document.querySelectorAll(`[${IP_ATTR}]`)].flatMap((el) => el.getAttribute(IP_ATTR).split(" "));
      sendResponse({ autoDetect, allIps, fields: fieldLabels, excluded: excludedLabels, ips: [...new Set(ips)] });
    });
    return true;
  });

  // Apply settings changes without reloading the page.
  ext.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (changes.fieldName || changes.excludedFields || changes.autoDetect || changes.allIps) {
      Settings.load().then((s) => {
        setSelection(s);
        document.querySelectorAll(`[${IP_ATTR}]`).forEach(undecorate);
        scan();
      });
    }
    if (changes.hashBadges || changes.vtApiKey) {
      Settings.load().then((s) => {
        hashBadges = s.hashBadges && Boolean(s.vtApiKey);
        removeHashBadges();
        scan();
      });
    }
    if (changes.knownIocs) {
      // Known indicators change verdicts: redo every badge.
      document.querySelectorAll(`[${IP_ATTR}]`).forEach(undecorate);
      removeHashBadges();
      scan();
    }
    if (changes.alertThreshold) {
      alertThreshold = changes.alertThreshold.newValue ?? Settings.DEFAULTS.alertThreshold;
      refreshAlerts();
    }
  });

  ready.then(() => {
    scan();
    let timer = null;
    new MutationObserver(() => {
      clearTimeout(timer);
      timer = setTimeout(scan, 300);
    }).observe(document.body, { childList: true, subtree: true, characterData: true });
  });
})();
