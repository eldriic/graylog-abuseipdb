/**
 * Toolbar popup: "Analyse" tab (hashes, domains / URLs and IPs of the active
 * tab, manual lookup, ticket summary, copy / export) and "Paramètres" tab
 * (shared settings panel).
 *
 * Opening the popup grants activeTab, so the text of any page (EDR console,
 * SIEM, webmail…) can be read once, without a standing site permission.
 */
const $ = (id) => document.getElementById(id);

// A toolbar popup has no tab of its own: anything else (tab, detached window)
// gets the full-width layout.
ext.tabs.getCurrent().then((tab) => {
  if (tab) document.documentElement.classList.add("in-tab");
}, () => {});

/** Indicators looked up per section and per popup opening, to spare the quotas. */
const MAX_ITEMS = { hash: 50, net: 30, ip: 50 };
/** Characters read per frame: enough for a long results page. */
const MAX_PAGE_TEXT = 2_000_000;
/** Domains of the services themselves, never worth a lookup. */
const SERVICE_DOMAINS = ["virustotal.com", "abuseipdb.com", "abuse.ch", "greynoise.io", "alienvault.com", "urlscan.io"];

const LEVELS = [
  { key: "high", label: "Élevé" },
  { key: "medium", label: "Moyen" },
  { key: "low", label: "Faible" },
  { key: "clean", label: "Propre" },
  { key: "known", label: "Connu" },
];

/** Results shown in each section ("hash", "net", "ip"), for copy / export / ticket. */
const lists = { hash: [], net: [], ip: [] };
/** Extra sources already looked up, by "kind:value" (filled when a card is opened). */
const enrichments = new Map();
/** Host of the analyzed page, for the ticket header. */
let pageHost = "";
/** Match pattern of the active tab's site when it is not authorized yet. */
let siteToEnable = null;
/** Increments on every page analysis, so late answers of a previous one are dropped. */
let generation = 0;
/** Compartment shown ("hash", "net", "ip"); `panePicked` once the analyst chose one. */
let pane = "hash";
let panePicked = false;

const valueOf = (d) => d.value ?? d.hash ?? d.ip;
const kindOf = (d) => d.kind ?? (d.ip !== undefined ? "ip" : "hash");
const plural = (n, one, many = `${one}s`) => `${n} ${n > 1 ? many : one}`;
const KIND_LABELS = { hash: "Hash", domain: "Domaine", url: "URL", ip: "IP" };

/* -------------------------------------------------------------------------- */
/* Lookups                                                                    */
/* -------------------------------------------------------------------------- */

/** `manual` lookups may use the AbuseIPDB quota reserve kept aside for them. */
async function lookupIp(ip, { manual = false } = {}) {
  const res = await ext.runtime.sendMessage({ type: "lookup", ip, manual });
  return res.ok ? res.data : { ip, error: res.error };
}

/** VirusTotal report of a hash, domain or URL. */
async function lookupVt(kind, value) {
  const res = await ext.runtime.sendMessage({ type: "vtLookup", kind, value });
  const base = kind === "hash" ? { kind, value, hash: value } : { kind, value };
  return res.ok ? { ...base, ...res.data } : { ...base, error: res.error, code: res.code };
}

async function lookupAny(kind, value, options) {
  return kind === "ip" ? lookupIp(value, options) : lookupVt(kind, value);
}

/* -------------------------------------------------------------------------- */
/* Cards                                                                      */
/* -------------------------------------------------------------------------- */

function levelOf(d) {
  if (d.known) return "known";
  if (kindOf(d) === "ip") {
    if (d.error) return "error";
    if (d.private) return "private";
    return IpUtils.level(d.score);
  }
  if (d.pending || d.code === "nokey") return "pending";
  if (d.error) return "error";
  if (d.found === undefined) return "pending";
  if (!d.found) return "unknown";
  return Ioc.vtLevel(d);
}

const date = (ms) => (ms ? new Date(ms).toLocaleString() : "");

function formatSize(bytes) {
  if (!bytes) return "";
  const units = ["o", "Ko", "Mo", "Go"];
  let i = 0;
  let n = bytes;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${n.toLocaleString(undefined, { maximumFractionDigits: i ? 1 : 0 })} ${units[i]}`;
}

function detailRows(d) {
  if (d.known) return [["Connu", d.known]];
  if (d.error) return [["Erreur", d.error]];
  const kind = kindOf(d);
  if (kind === "ip") {
    if (d.private) return [["Info", "Adresse privée ou réservée, pas de recherche"]];
    return [
      ["Signalements", `${d.totalReports} (${d.distinctUsers} sources)`],
      ["Pays", d.countryName && `${d.countryName} (${d.countryCode})`],
      ["Région", d.region],
      ["Ville", d.city],
      ["ISP", d.isp],
      ["Org / ASN", [d.org, d.asn && "AS" + d.asn].filter(Boolean).join(" · ")],
      ["Domaine", d.domain],
      ["Usage", d.usageType],
      ["Tor", d.isTor ? "Oui" : "Non"],
      ["Whitelist", d.isWhitelisted ? "Oui" : "Non"],
      ["Dernier signal.", d.lastReportedAt ? new Date(d.lastReportedAt).toLocaleString() : "—"],
    ];
  }
  if (d.found === false) return [["Info", "Inconnu de VirusTotal (jamais soumis)."]];
  if (d.found === undefined) return [["Info", "Pas encore analysé."]];
  const detections = [
    "Détections",
    `${d.malicious} malveillant${d.malicious > 1 ? "s" : ""}, ${d.suspicious} suspect${d.suspicious > 1 ? "s" : ""} sur ${d.engines} moteurs`,
  ];
  const common = [["Tags", d.tags?.join(", ")], ["Réputation", d.reputation !== undefined && String(d.reputation)]];
  if (kind === "domain") {
    return [detections, ["Catégories", d.categories], ["Registrar", d.registrar], ["Créé le", date(d.created)], ...common, ["Dern. analyse", date(d.lastAnalysis)]];
  }
  if (kind === "url") {
    return [
      detections,
      ["Menace", d.threat],
      ["Titre", d.title],
      ["Redirige vers", d.finalUrl],
      ["Code HTTP", d.status && String(d.status)],
      ["Catégories", d.categories],
      ...common,
      ["1re soumission", date(d.firstSeen)],
      ["Dern. analyse", date(d.lastAnalysis)],
    ];
  }
  return [
    detections,
    ["Menace", d.threat],
    ["Nom", d.name],
    ["Type", d.fileType],
    ["Taille", formatSize(d.size)],
    ["Signataire", d.signer],
    ...common,
    ["1re soumission", date(d.firstSeen)],
    ["Dern. analyse", date(d.lastAnalysis)],
    ["SHA-256", d.sha256 !== d.value && d.sha256],
    ["MD5", d.md5 !== d.value && d.md5],
    ["SHA-1", d.sha1 !== d.value && d.sha1],
  ];
}

/** Score pill text and the line under the indicator. */
function face(d) {
  const kind = kindOf(d);
  const type = kind === "hash" ? Ioc.hashType(valueOf(d)) : KIND_LABELS[kind];
  if (d.known) return ["connu", `${type} · ${d.known}`];
  if (kind === "ip") {
    if (d.error) return ["err", d.error];
    if (d.private) return ["privée", "Adresse privée"];
    const place = [d.city, d.countryCode].filter(Boolean).join(", ");
    return [`${d.score}%`, [place, d.isTor && "TOR", d.isp].filter(Boolean).join(" · ")];
  }
  if (d.pending) return ["…", `${type} · en attente de VirusTotal`];
  if (d.code === "nokey") return ["—", `${type} · clé VirusTotal manquante`];
  if (d.error) return ["err", `${type} · ${d.error}`];
  if (d.found === undefined) return ["—", `${type} · non analysé`];
  if (!d.found) return ["?", `${type} · inconnu de VirusTotal`];
  return [`${d.malicious}/${d.engines}`, [type, d.threat || d.name || d.title || d.categories].filter(Boolean).join(" · ")];
}

/** Temporary confirmation on a button (label, or colour for icon buttons). */
function flash(button, text) {
  if (button.classList.contains("act")) {
    button.classList.add("done");
    setTimeout(() => button.classList.remove("done"), 1200);
    return;
  }
  const original = button.textContent;
  button.textContent = text;
  setTimeout(() => (button.textContent = original), 1500);
}

async function copy(button, text) {
  try {
    await navigator.clipboard.writeText(text);
    flash(button, "✓ Copié");
  } catch {
    flash(button, "Échec");
  }
}

function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function linkNode(text, href) {
  const a = el("a", "", `${text} ↗`);
  a.href = href;
  a.target = "_blank";
  a.rel = "noopener noreferrer";
  return a;
}

/** "Autres sources" block of a card, filled the first time the card is opened. */
function sourcesBlock(d) {
  const box = el("div", "sources");
  box.append(el("div", "sources-title", "Autres sources"), el("div", "muted small", "Recherche…"));
  const key = `${kindOf(d)}:${valueOf(d)}`;

  const render = (sources) => {
    const rows = sources.map((src) => {
      const row = el("div", "source-row");
      const dot = el("span", `dot lvl-${src.level ?? (src.status === "error" ? "error" : "pending")}`);
      const main = el("div", "source-main");
      const head = el("div", "");
      head.append(el("b", "", src.source), ` ${src.verdict}`);
      main.appendChild(head);
      for (const [k, v] of src.fields ?? []) if (v) main.appendChild(el("div", "muted small", `${k} : ${v}`));
      row.append(dot, main);
      if (src.link) row.appendChild(linkNode("", src.link));
      return row;
    });
    box.replaceChildren(el("div", "sources-title", "Autres sources"), ...(rows.length ? rows : [el("div", "muted small", "Aucune source pour cet indicateur.")]));
  };

  box.load = async () => {
    if (box.dataset.loaded) return;
    box.dataset.loaded = "1";
    if (enrichments.has(key)) return render(enrichments.get(key));
    const res = await ext.runtime.sendMessage({ type: "enrich", kind: kindOf(d), value: valueOf(d) });
    const sources = res.ok ? res.sources : [{ source: "Vigie", status: "error", verdict: res.error }];
    enrichments.set(key, sources);
    render(sources);
  };
  return box;
}

/** "Marquer comme connu" form: adds the indicator to the known list of the settings. */
function knownForm(d, onAdded) {
  const form = el("form", "known-form");
  const input = el("input");
  input.type = "text";
  input.placeholder = "Note : VPN, outil interne… (facultatif)";
  input.setAttribute("aria-label", "Note de l'indicateur connu");
  const button = el("button", "secondary small-btn", "Marquer comme connu");
  button.type = "submit";
  form.append(input, button);
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    const note = input.value.trim();
    const { knownIocs } = await Settings.load();
    await Settings.save({ knownIocs: Known.add(knownIocs, valueOf(d), note) });
    onAdded(note || "Indicateur connu");
  });
  return form;
}

/** Card of an indicator, clickable to show its details. */
function buildCard(d) {
  const li = $("cardTpl").content.firstElementChild.cloneNode(true);
  const kind = kindOf(d);
  const value = valueOf(d);
  const [score, meta] = face(d);

  li.dataset.key = `${kind}:${value}`;
  const pill = li.querySelector(".score");
  pill.classList.add(`lvl-${levelOf(d)}`);
  pill.textContent = score;
  if (kind !== "ip" && d.found) pill.title = "Moteurs antivirus qui jugent l'indicateur malveillant";
  li.querySelector(".ioc").textContent = value;
  li.querySelector(".ioc").title = value;
  li.querySelector(".meta").textContent = meta;

  const [mainLabel, mainLink] = Ioc.links.main(kind, value);
  const copyBtn = li.querySelector('[data-act="copy"]');
  copyBtn.title = `Copier le lien ${mainLabel}`;
  copyBtn.setAttribute("aria-label", copyBtn.title);
  copyBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    copy(copyBtn, mainLink);
  });
  const open = li.querySelector('[data-act="open"]');
  open.href = mainLink;
  open.title = `Ouvrir sur ${mainLabel}`;
  open.setAttribute("aria-label", open.title);
  open.addEventListener("click", (e) => e.stopPropagation());
  if (kind === "ip" && d.private) li.querySelector(".actions").hidden = true;

  const details = el("dl", "details");
  for (const [k, v] of detailRows(d)) {
    if (!v) continue;
    const dd = el("dd", /^(SHA|MD5)|Redirige/.test(k) ? "mono" : "", v);
    details.append(el("dt", "", k), dd);
  }
  let sources = null;
  if (!d.private && !d.known) {
    const links = el("div", "links");
    for (const [text, href] of Ioc.links.all(kind, value)) links.appendChild(linkNode(text, href));
    details.appendChild(links);
    sources = sourcesBlock(d);
    details.appendChild(sources);
    details.appendChild(
      knownForm(d, (note) => {
        const known = { ...d, known: note };
        replaceResult(known);
        li.replaceWith(openCard(buildCard(known)));
      }),
    );
  }
  details.hidden = true;
  li.querySelector(".details").replaceWith(details);
  li.openDetails = () => {
    details.hidden = false;
    li.classList.add("open");
    sources?.load();
  };
  li.querySelector(".ioc-row").addEventListener("click", () => {
    if (details.hidden) li.openDetails();
    else {
      details.hidden = true;
      li.classList.remove("open");
    }
  });
  return li;
}

const openCard = (card) => (card.openDetails(), card);

/** Updates a result in its section after it was marked as known. */
function replaceResult(d) {
  const key = `${kindOf(d)}:${valueOf(d)}`;
  for (const [section, results] of Object.entries(lists)) {
    const i = results.findIndex((r) => `${kindOf(r)}:${valueOf(r)}` === key);
    if (i >= 0) {
      results[i] = d;
      renderSummary(section);
    }
  }
}

/** Replaces a card in place, keeping it open if it was. */
function updateCard(section, d) {
  const key = `${kindOf(d)}:${valueOf(d)}`;
  const old = [...$(`${section}List`).children].find((li) => li.dataset.key === key);
  if (!old) return;
  const card = buildCard(d);
  old.replaceWith(old.classList.contains("open") ? openCard(card) : card);
}

/* -------------------------------------------------------------------------- */
/* Sections                                                                   */
/* -------------------------------------------------------------------------- */

function renderSummary(section) {
  const summary = $(`${section}Summary`);
  summary.replaceChildren();
  let worst = null;
  for (const l of LEVELS) {
    const n = lists[section].filter((d) => levelOf(d) === l.key).length;
    if (!n) continue;
    summary.appendChild(el("span", `lvl-${l.key}`, `${l.label} ${n}`));
    if (!worst && l.key !== "known") worst = l;
  }
  const dot = $(`${section}Dot`);
  dot.className = worst ? `seg-dot lvl-${worst.key}` : "seg-dot";
  dot.title = worst ? `Pire verdict : ${worst.label.toLowerCase()}` : "";
}

/* -------------------------------------------------------------------------- */
/* Compartments                                                               */
/* -------------------------------------------------------------------------- */

const paneButtons = () => document.querySelectorAll(".seg-btn");

function showPane(name) {
  pane = name;
  for (const btn of paneButtons()) {
    const active = btn.dataset.pane === name;
    btn.classList.toggle("active", active);
    btn.setAttribute("aria-selected", active);
    $(`${btn.dataset.pane}Section`).hidden = !active;
  }
}

/** Indicators found in a section (before the per-section lookup limit). */
const countOf = (section) => Number($(`${section}Count`).textContent) || 0;

function setCount(section, n) {
  $(`${section}Count`).textContent = n ? String(n) : "";
  document.querySelector(`.seg-btn[data-pane="${section}"]`).classList.toggle("empty", !n);
  // Until the analyst picks one, leave an empty compartment for the first one with indicators.
  if (panePicked || countOf(pane)) return;
  const first = Object.keys(lists).find(countOf);
  if (first) showPane(first);
}

for (const btn of paneButtons()) {
  btn.addEventListener("click", () => {
    panePicked = true;
    showPane(btn.dataset.pane);
  });
}

function setResults(section, results, { render = true } = {}) {
  lists[section] = results;
  renderSummary(section);
  if (render) $(`${section}List`).replaceChildren(...results.map(buildCard));
  for (const btn of document.querySelectorAll(`[data-section="${section}"]`)) btn.disabled = !results.length;
  $("copyTicket").disabled = !Object.values(lists).some((l) => l.length);
}

function setEmpty(section, text) {
  $(`${section}Empty`).textContent = text;
  $(`${section}Empty`).hidden = !text;
}

function setNotice(section, nodes) {
  $(`${section}Notice`).replaceChildren(...nodes);
  $(`${section}Notice`).hidden = !nodes.length;
}

function settingsLink(text) {
  const a = el("a", "", text);
  a.href = "#";
  a.dataset.openSettings = "";
  return a;
}

/** Most detected first, then unknown, then not analyzed / errors, known last. */
function vtRank(d) {
  if (d.known) return -1;
  if (d.found) return 1000 + d.malicious * 10 + d.suspicious;
  if (d.found === false) return 1;
  return 0;
}

/**
 * Hashes ("hash" section) or domains and URLs ("net" section): VirusTotal
 * lookups, automatic or behind a button, paced by the background.
 */
async function analyzeVt(section, items, total, gen) {
  const { vtApiKey, vtAutoLookup, vtPerMinute } = await Settings.load();
  setCount(section, total);
  if (!items.length) {
    setResults(section, []);
    return setEmpty(section, section === "hash" ? "Aucun hash (MD5, SHA-1, SHA-256) sur cette page." : "Aucun domaine ni URL externe sur cette page.");
  }
  setEmpty(section, total > items.length ? `${total - items.length} autres non affichés.` : "");

  if (!vtApiKey) {
    setNotice(section, ["Ajoutez une clé VirusTotal pour obtenir les scores. ", settingsLink("Paramètres")]);
    // Known indicators still show as such without a key.
    const results = await Promise.all(items.map(({ kind, value }) => lookupVt(kind, value)));
    if (gen === generation) setResults(section, results);
    return;
  }
  if (!vtAutoLookup) {
    const run = el("button", "small-btn", `Analyser ${plural(items.length, "indicateur")} sur VirusTotal`);
    run.type = "button";
    run.addEventListener("click", () => lookupAllVt(section, items, gen, vtPerMinute));
    setNotice(section, [run]);
    return setResults(section, items.map(({ kind, value }) => (kind === "hash" ? { kind, value, hash: value } : { kind, value })));
  }
  setNotice(section, []);
  await lookupAllVt(section, items, gen, vtPerMinute);
}

async function lookupAllVt(section, items, gen, perMinute) {
  setNotice(section, []);
  const results = items.map(({ kind, value }) => ({ kind, value, hash: kind === "hash" ? value : undefined, pending: true }));
  setResults(section, results);

  let pending = items.length;
  const progress = () => {
    if (!pending) return setNotice(section, []);
    const minutes = Math.ceil(pending / perMinute);
    setNotice(section, [
      `VirusTotal : ${plural(pending, "indicateur")} en attente` +
        (pending > perMinute ? ` (≈ ${minutes} min, ${perMinute} req./min). Vous pouvez fermer la popup : les résultats seront en cache.` : "…"),
    ]);
  };
  progress();

  await Promise.all(
    items.map(async ({ kind, value }, i) => {
      const d = await lookupVt(kind, value);
      if (gen !== generation) return;
      results[i] = d;
      pending--;
      updateCard(section, d);
      setResults(section, results, { render: false });
      progress();
    }),
  );
  if (gen !== generation) return;
  // Sort once everything is in, so cards do not move under the cursor meanwhile.
  results.sort((a, b) => vtRank(b) - vtRank(a));
  setResults(section, results);
}

/**
 * IPs of the page: the fields chosen in the settings on an authorized site
 * (where the content script adds badges), every IP of the text elsewhere.
 */
async function pageIps(tab, text) {
  const site = tab?.url ? Sites.patternFor(tab.url) : null;
  const authorized = site && (await ext.permissions.contains({ origins: [site] }));
  siteToEnable = site && !authorized ? site : null;
  $("siteHint").hidden = !siteToEnable;
  if (siteToEnable) $("siteHost").textContent = new URL(tab.url).hostname;

  if (authorized) {
    try {
      const page = await ext.tabs.sendMessage(tab.id, { type: "getPageIps", rescan: true });
      const except = page.excluded.length ? ` (sauf ${page.excluded.join(", ")})` : "";
      const source = page.allIps ? `Toutes les IP${except}` : page.autoDetect ? `Colonnes d'IP${except}` : page.fields.join(", ");
      return { ips: page.ips, source };
    } catch {
      // Content script not started yet (page opened before the authorization): use the text.
    }
  }
  return { ips: IpUtils.findAll(text), source: "Texte de la page" };
}

async function analyzeIps(tab, text, gen) {
  const { apiKey } = await Settings.load();
  const { ips, source } = await pageIps(tab, text);
  if (gen !== generation) return;
  $("ipSource").textContent = source;
  setCount("ip", ips.length);
  setNotice("ip", apiKey ? [] : ["Ajoutez une clé AbuseIPDB pour obtenir les scores. ", settingsLink("Paramètres")]);

  if (!ips.length) {
    setResults("ip", []);
    return setEmpty("ip", "Aucune adresse IP sur cette page.");
  }
  const shown = ips.slice(0, MAX_ITEMS.ip);
  setEmpty("ip", `Analyse de ${plural(shown.length, "IP", "IP")}…`);
  const results = await Promise.all(shown.map((ip) => lookupIp(ip)));
  if (gen !== generation) return;
  setEmpty("ip", ips.length > shown.length ? `${ips.length - shown.length} autres IP non analysées.` : "");

  // Most dangerous first; private, errored and known IPs at the bottom.
  const rank = (d) => (d.known ? -3 : d.error ? -2 : d.private ? -1 : d.score);
  results.sort((a, b) => rank(b) - rank(a));
  setResults("ip", results);
}

/* -------------------------------------------------------------------------- */
/* Page                                                                       */
/* -------------------------------------------------------------------------- */

/**
 * Visible text of the tab and its frames, plus the attributes where consoles
 * often keep the full value of a truncated indicator (title, aria-label,
 * href, inputs). Password fields are never read.
 */
async function readPageText(tabId) {
  const func = (max) => {
    const parts = [document.body?.innerText ?? ""];
    for (const node of document.querySelectorAll("[title], [aria-label], input:not([type=password]), textarea")) {
      parts.push(node.getAttribute("title") ?? "", node.getAttribute("aria-label") ?? "", node.value ?? "");
    }
    // Links of the content (phishing e-mails hide the real target behind the text).
    for (const a of document.querySelectorAll("main a[href^=http], article a[href^=http], [role=main] a[href^=http]")) {
      parts.push(a.href);
    }
    return parts.join("\n").slice(0, max);
  };
  let results;
  try {
    results = await ext.scripting.executeScript({ target: { tabId, allFrames: true }, func, args: [MAX_PAGE_TEXT] });
  } catch {
    // Frames of other origins may be out of reach: the top frame alone then.
    results = await ext.scripting.executeScript({ target: { tabId }, func, args: [MAX_PAGE_TEXT] });
  }
  return results.map((r) => r?.result ?? "").join("\n");
}

/** Last two labels of a host ("security.microsoft.com" → "microsoft.com"). */
const siteOf = (host) => host.split(".").slice(-2).join(".");

/** URLs then domains of the text, without the analyzed site itself nor the lookup services. */
function pageNetItems(text, host) {
  const ignored = [siteOf(host), ...SERVICE_DOMAINS].filter(Boolean);
  const external = (h) => h && !ignored.some((d) => h === d || h.endsWith(`.${d}`));
  const urls = Ioc.findUrls(text).filter((u) => external(Ioc.hostOf(u)));
  const domains = Ioc.findDomains(text).filter(external);
  return [...urls.map((value) => ({ kind: "url", value })), ...domains.map((value) => ({ kind: "domain", value }))];
}

async function analyzePage() {
  const gen = ++generation;
  panePicked = false;
  for (const section of Object.keys(lists)) {
    setNotice(section, []);
    setResults(section, []);
    setEmpty(section, "");
    setCount(section, 0);
  }
  $("ipSource").textContent = "";
  for (const section of Object.keys(lists)) setEmpty(section, "Lecture de la page…");
  $("siteHint").hidden = true;

  const [tab] = await ext.tabs.query({ active: true, currentWindow: true });
  pageHost = Ioc.hostOf(tab?.url ?? "") ?? "";
  let text;
  try {
    text = Ioc.refang(await readPageText(tab.id));
  } catch {
    for (const section of Object.keys(lists)) {
      setEmpty(section, "Cette page ne peut pas être analysée (page du navigateur ou boutique d'extensions). Saisissez un indicateur ci-dessus.");
    }
    return;
  }
  if (gen !== generation) return;

  const hashes = Ioc.findHashes(text).map((value) => ({ kind: "hash", value }));
  const net = pageNetItems(text, pageHost);
  // Hashes are requested first, so VirusTotal answers them first.
  await Promise.all([
    analyzeVt("hash", hashes.slice(0, MAX_ITEMS.hash), hashes.length, gen),
    analyzeVt("net", net.slice(0, MAX_ITEMS.net), net.length, gen),
    analyzeIps(tab, text, gen),
  ]);
}

$("enableSite").addEventListener("click", () => {
  const origins = [siteToEnable];
  // Nothing may be awaited before request(): Firefox requires it to run within
  // the click. Firefox may also close the popup to show its prompt; the
  // background then activates the site on its own (permissions.onAdded).
  ext.permissions.request({ origins }).then(async (granted) => {
    if (!granted) return;
    await ext.runtime.sendMessage({ type: "enableSites", origins });
    refresh();
  });
});

/* -------------------------------------------------------------------------- */
/* Manual lookup                                                              */
/* -------------------------------------------------------------------------- */

async function manualLookup() {
  const out = $("lookupResult");
  const ioc = Ioc.classify($("iocInput").value);
  if (!ioc) {
    const msg = el("div", "status small", "Aucune IP, aucun hash, domaine ni URL dans la saisie.");
    msg.dataset.kind = "error";
    out.replaceChildren(msg);
    return;
  }
  $("iocInput").value = ioc.value;
  out.replaceChildren(el("div", "muted small", ioc.kind === "ip" ? "Recherche sur AbuseIPDB…" : "Recherche sur VirusTotal…"));

  const d = await lookupAny(ioc.kind, ioc.value, { manual: true });
  const ul = el("ul", "ioc-list");
  ul.appendChild(openCard(buildCard(d)));
  out.replaceChildren(ul);
}

$("lookupForm").addEventListener("submit", (e) => {
  e.preventDefault();
  manualLookup();
});

/* -------------------------------------------------------------------------- */
/* Copy and export                                                            */
/* -------------------------------------------------------------------------- */

const defang = () => $("defang").checked;

function download(content, prefix) {
  const blob = new Blob([content], { type: "text/csv;charset=utf-8" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${prefix}-${new Date().toISOString().slice(0, 19).replace(/[T:]/g, "-")}.csv`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
}

$("copyTicket").addEventListener("click", () =>
  copy(
    $("copyTicket"),
    IpExport.ticket({ hashes: lists.hash, net: lists.net, ips: lists.ip, enrichments, defang: defang(), page: pageHost }),
  ),
);
$("defang").addEventListener("change", () => Settings.save({ defang: defang() }));

for (const section of ["hash", "net"]) {
  $(`${section}Copy`).addEventListener("click", (e) => copy(e.currentTarget, IpExport.valuesToText(lists[section], defang())));
  $(`${section}Links`).addEventListener("click", (e) => copy(e.currentTarget, IpExport.vtLinksToText(lists[section])));
  $(`${section}Csv`).addEventListener("click", () => download(IpExport.hashesToCsv(lists[section]), section === "hash" ? "vigie-hashes" : "vigie-domaines-url"));
}
$("ipCopy").addEventListener("click", () => copy($("ipCopy"), IpExport.toText(lists.ip, defang())));
$("ipCsv").addEventListener("click", () => download(IpExport.toCsv(lists.ip), "vigie-ip"));

/* -------------------------------------------------------------------------- */
/* Tabs and startup                                                           */
/* -------------------------------------------------------------------------- */

function showTab(name) {
  for (const tab of document.querySelectorAll(".tab")) {
    const active = tab.dataset.tab === name;
    tab.classList.toggle("active", active);
    tab.setAttribute("aria-selected", active);
    $(`tab-${tab.dataset.tab}`).hidden = !active;
  }
}

for (const tab of document.querySelectorAll(".tab")) {
  tab.addEventListener("click", () => showTab(tab.dataset.tab));
}
// "Paramètres" links, including the ones added to notices at runtime.
document.addEventListener("click", (e) => {
  if (!e.target.closest?.("[data-open-settings]")) return;
  e.preventDefault();
  showTab("settings");
});

async function refresh() {
  const btn = $("refresh");
  if (btn.disabled) return;
  btn.disabled = true;
  btn.classList.add("spinning");
  try {
    await analyzePage();
  } finally {
    btn.disabled = false;
    btn.classList.remove("spinning");
  }
}
$("refresh").addEventListener("click", refresh);

async function renderKeyBanner() {
  const { apiKey, vtApiKey, defang: defangOn } = await Settings.load();
  $("noKey").hidden = Boolean(apiKey || vtApiKey);
  $("defang").checked = defangOn;
  return Boolean(apiKey || vtApiKey);
}

SettingsPanel.mount($("tab-settings"));
$("tab-settings").addEventListener("settings-saved", renderKeyBanner);

async function init() {
  const hasKey = await renderKeyBanner();
  // Without any API key the only useful thing to do is configure one.
  showTab(hasKey ? "analysis" : "settings");

  // Text selected on a page and sent here by the "Analyser avec Vigie" context menu.
  const { text } = await ext.runtime.sendMessage({ type: "takePendingLookup" });
  if (text) {
    $("iocInput").value = text;
    showTab("analysis");
    manualLookup();
  }
}

showPane(pane);
init();
refresh();
