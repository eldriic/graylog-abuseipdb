/**
 * Background script (Firefox event page / Chromium service worker).
 *
 * Performs every network lookup (AbuseIPDB for IPs; VirusTotal for hashes,
 * domains and URLs; MalwareBazaar, GreyNoise and AlienVault OTX on demand) so
 * requests are not subject to the analyzed page's CORS / CSP rules, skips known
 * indicators, caches results in storage.local, records daily usage, protects
 * the AbuseIPDB quota and paces VirusTotal requests. It also registers the
 * content script on the authorized sites, owns the context menu and the
 * toolbar badge.
 */

// Chromium service workers load shared helpers here; Firefox loads them via the manifest.
if (typeof importScripts === "function") {
  importScripts(
    "/shared/api.js",
    "/shared/ip.js",
    "/shared/ioc.js",
    "/shared/known.js",
    "/shared/settings.js",
    "/shared/sites.js",
  );
}

const CACHE_PREFIX = "cache:";
const VT_CACHE_PREFIX = "vt:";
// Extra sources (MalwareBazaar, GreyNoise, OTX), looked up on demand.
const ENRICH_CACHE_PREFIX = "src:";
const CACHE_PREFIXES = [CACHE_PREFIX, VT_CACHE_PREFIX, ENRICH_CACHE_PREFIX];
// An indicator unknown to a source may be reported soon: ask again after an hour.
const NOT_FOUND_CACHE_HOURS = 1;
const VT_API = "https://www.virustotal.com/api/v3";
const CACHE_PURGE_INTERVAL_MS = 3600e3;
const MAX_CONCURRENT_LOOKUPS = 4;
const MENU_ID = "lookup-selection";
const CONTENT_SCRIPT = {
  // Historical id, kept so the registration persisted by earlier versions is reused.
  id: "graylog",
  js: ["shared/api.js", "shared/ip.js", "shared/ioc.js", "shared/settings.js", "content/content.js"],
  css: ["content/content.css"],
};

// Manifest V3 (Chromium) / Manifest V2 (Firefox).
const action = ext.action ?? ext.browserAction;

/** Error carrying a machine-readable code ("quota") for the UI. */
class LookupError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

/* -------------------------------------------------------------------------- */
/* Usage and quota                                                            */
/* -------------------------------------------------------------------------- */

// Storage has no atomic increment: chain updates so parallel lookups don't lose counts.
let usageQueue = Promise.resolve();

/** Counts one request of the day under `key`: "usage" (AbuseIPDB) or "vtUsage" (VirusTotal). */
function recordUsage(key = "usage") {
  usageQueue = usageQueue.then(async () => {
    const { [key]: usage = {} } = await ext.storage.local.get(key);
    const today = Settings.dayKey();
    usage[today] = (usage[today] || 0) + 1;
    const keep = new Set(Settings.lastDays(Settings.USAGE_RETENTION_DAYS));
    for (const day of Object.keys(usage)) if (!keep.has(day)) delete usage[day];
    await ext.storage.local.set({ [key]: usage });
  });
  return usageQueue;
}

/** Refuses a lookup before it reaches AbuseIPDB when the quota cannot afford it. */
async function checkQuota({ quotaReserve }, manual) {
  const quota = Settings.liveQuota((await ext.storage.local.get("quota")).quota);
  if (!quota) return;
  const reset = Settings.nextResetTime();
  if (quota.remaining <= 0) {
    throw new LookupError(`Quota AbuseIPDB épuisé, réinitialisation à ${reset}.`, "quota");
  }
  if (!manual && quota.remaining <= quotaReserve) {
    throw new LookupError(
      `Réserve de quota atteinte (${quota.remaining} requêtes restantes) : recherches ` +
        `automatiques suspendues jusqu'à ${reset}. La recherche manuelle reste possible.`,
      "quota",
    );
  }
}

/* -------------------------------------------------------------------------- */
/* Lookups                                                                    */
/* -------------------------------------------------------------------------- */

async function fetchAbuse(ip, { apiKey, maxAgeDays }) {
  const url =
    `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}` +
    `&maxAgeInDays=${maxAgeDays}&verbose`;
  const res = await fetch(url, {
    headers: { Key: apiKey, Accept: "application/json" },
  });
  // Rejected requests (invalid key, rate limited) do not consume the quota.
  if (res.ok) await recordUsage();

  const remaining = res.headers.get("X-RateLimit-Remaining");
  if (remaining !== null) {
    const limit = Number(res.headers.get("X-RateLimit-Limit"));
    await ext.storage.local.set({ quota: { remaining: Number(remaining), limit, ts: Date.now() } });
  }

  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = body?.errors?.[0]?.detail || `HTTP ${res.status}`;
    throw new LookupError(`AbuseIPDB: ${detail}`, res.status === 429 ? "quota" : undefined);
  }
  return body.data;
}

// AbuseIPDB does not return the city, so geolocation comes from ipwho.is.
async function fetchGeo(ip) {
  try {
    const res = await fetch(`https://ipwho.is/${encodeURIComponent(ip)}`);
    if (!res.ok) return null;
    const body = await res.json();
    return body.success ? body : null;
  } catch {
    return null;
  }
}

// At most MAX_CONCURRENT_LOOKUPS requests in flight: a large Graylog page must
// not fire hundreds of requests at once, and the quota check stays meaningful.
let activeLookups = 0;
const waitingLookups = [];

async function withLookupSlot(fn) {
  if (activeLookups < MAX_CONCURRENT_LOOKUPS) activeLookups++;
  else await new Promise((resolve) => waitingLookups.push(resolve));
  try {
    return await fn();
  } finally {
    // Hand the slot over directly so no newcomer can overtake a waiting lookup.
    const next = waitingLookups.shift();
    if (next) next();
    else activeLookups--;
  }
}

/**
 * Reputation and geolocation of an IP. `manual` lookups (typed by the user)
 * may use the quota reserve; automatic ones (page scan) may not.
 */
async function lookup(ip, { manual = false } = {}) {
  if (!IpUtils.isValid(ip)) throw new LookupError(`Adresse IP invalide : ${ip}`);
  if (IpUtils.isPrivate(ip)) return { ip, private: true };

  const settings = await Settings.load();
  const known = knownEntry(settings, "ip", ip);
  if (known) return { ip, known: known.note || "Indicateur connu" };
  if (!settings.apiKey) {
    throw new LookupError("Clé API AbuseIPDB manquante (voir les paramètres de l'extension)");
  }
  purgeCacheThrottled(settings.cacheHours);

  const cacheKey = CACHE_PREFIX + ip;
  const cached = (await ext.storage.local.get(cacheKey))[cacheKey];
  if (isFresh(cached, settings.cacheHours)) return cached.data;

  return withLookupSlot(async () => {
    await checkQuota(settings, manual);
    const [abuse, geo] = await Promise.all([fetchAbuse(ip, settings), fetchGeo(ip)]);
    const data = {
      ip,
      score: abuse.abuseConfidenceScore,
      totalReports: abuse.totalReports,
      distinctUsers: abuse.numDistinctUsers,
      lastReportedAt: abuse.lastReportedAt,
      isp: abuse.isp,
      domain: abuse.domain,
      usageType: abuse.usageType,
      isTor: abuse.isTor,
      isWhitelisted: abuse.isWhitelisted,
      countryCode: abuse.countryCode || geo?.country_code,
      countryName: abuse.countryName || geo?.country,
      city: geo?.city,
      region: geo?.region,
      asn: geo?.connection?.asn,
      org: geo?.connection?.org,
    };
    if (settings.cacheHours > 0) {
      await ext.storage.local.set({ [cacheKey]: { ts: Date.now(), data } });
    }
    return data;
  });
}

const inflight = new Map();

/** Deduplicates concurrent lookups of the same IP (same IP on many rows). */
function lookupOnce(ip, options = {}) {
  const key = `${options.manual ? "manual" : "auto"}:${ip}`;
  if (!inflight.has(key)) {
    inflight.set(key, lookup(ip, options).finally(() => inflight.delete(key)));
  }
  return inflight.get(key);
}

/** Validates an API key with a single real request (counts against the quota). */
async function testKey(apiKey) {
  await fetchAbuse("8.8.8.8", { apiKey, maxAgeDays: 1 });
  const { quota } = await ext.storage.local.get("quota");
  return quota;
}

/* -------------------------------------------------------------------------- */
/* Known indicators                                                           */
/* -------------------------------------------------------------------------- */

let knownCache = { text: null, entries: [] };

/** The known-indicator entry matching `value`, or null (parsed list reused while unchanged). */
function knownEntry({ knownIocs }, kind, value) {
  if (knownCache.text !== knownIocs) knownCache = { text: knownIocs, entries: Known.parse(knownIocs) };
  return Known.match(knownCache.entries, kind, value);
}

/* -------------------------------------------------------------------------- */
/* VirusTotal                                                                 */
/* -------------------------------------------------------------------------- */

// Free VirusTotal keys allow 4 requests per minute: requests wait for a free
// spot in a sliding one-minute window instead of being rejected (HTTP 429).
const vtSent = [];
let vtGate = Promise.resolve();

function vtSlot(perMinute) {
  vtGate = vtGate.then(async () => {
    for (;;) {
      const now = Date.now();
      while (vtSent.length && now - vtSent[0] >= 60e3) vtSent.shift();
      if (vtSent.length < perMinute) break;
      await new Promise((resolve) => setTimeout(resolve, 60e3 - (now - vtSent[0]) + 50));
    }
    vtSent.push(Date.now());
  });
  return vtGate;
}

/** URL identifier of the VirusTotal API: unpadded base64url of the URL. */
function vtUrlId(url) {
  const bytes = new TextEncoder().encode(url);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const VT_PATHS = {
  hash: (v) => `files/${encodeURIComponent(v)}`,
  domain: (v) => `domains/${encodeURIComponent(v)}`,
  url: (v) => `urls/${vtUrlId(v)}`,
};

/** Raw VirusTotal report of an indicator, or null when it is unknown (HTTP 404). */
async function fetchVt(kind, value, { vtApiKey }) {
  const res = await fetch(`${VT_API}/${VT_PATHS[kind](value)}`, {
    headers: { "x-apikey": vtApiKey, Accept: "application/json" },
  });
  if (res.ok || res.status === 404) await recordUsage("vtUsage");
  if (res.status === 404) return null;
  const body = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = body?.error?.message || `HTTP ${res.status}`;
    throw new LookupError(`VirusTotal : ${detail}`, res.status === 429 ? "quota" : undefined);
  }
  return body.data;
}

const seconds = (t) => t && t * 1000;

/** The fields of a VirusTotal report shown by the extension. */
function vtSummary(kind, value, report) {
  // `hash` is kept on file results: exports and older cache entries use it.
  const base = kind === "hash" ? { kind, value, hash: value } : { kind, value };
  if (!report) return { ...base, found: false };
  const a = report.attributes ?? {};
  const stats = a.last_analysis_stats ?? {};
  const count = (k) => stats[k] || 0;
  const common = {
    ...base,
    found: true,
    malicious: count("malicious"),
    suspicious: count("suspicious"),
    // Engines that gave a verdict (unsupported types and timeouts excluded).
    engines: count("malicious") + count("suspicious") + count("undetected") + count("harmless"),
    reputation: a.reputation,
    tags: a.tags?.slice(0, 8),
    lastAnalysis: seconds(a.last_analysis_date),
  };
  const categories = [...new Set(Object.values(a.categories ?? {}))].slice(0, 4).join(", ") || undefined;
  if (kind === "domain") {
    return { ...common, categories, registrar: a.registrar, created: seconds(a.creation_date) };
  }
  if (kind === "url") {
    return {
      ...common,
      categories,
      title: a.title,
      finalUrl: a.last_final_url !== value ? a.last_final_url : undefined,
      status: a.last_http_response_code,
      firstSeen: seconds(a.first_submission_date),
      threat: a.threat_names?.slice(0, 3).join(", ") || undefined,
    };
  }
  return {
    ...common,
    name: a.meaningful_name || a.names?.[0],
    fileType: a.type_description,
    threat: a.popular_threat_classification?.suggested_threat_label,
    size: a.size,
    signer: a.signature_info?.signers?.split(";")[0]?.trim(),
    firstSeen: seconds(a.first_submission_date),
    sha256: a.sha256 || report.id,
    md5: a.md5,
    sha1: a.sha1,
  };
}

/** Normalized value of an indicator of a VirusTotal kind, or a LookupError. */
function vtValue(kind, value) {
  const v = String(value ?? "").trim();
  if (kind === "hash" && Ioc.hashType(v)) return v.toLowerCase();
  if (kind === "domain" && /^[a-z0-9.-]+\.[a-z0-9-]{2,}$/i.test(v)) return v.toLowerCase();
  if (kind === "url" && Ioc.hostOf(v)) return v;
  throw new LookupError(`Indicateur invalide : ${v}`);
}

async function vtLookup(kind, value) {
  value = vtValue(kind, value);
  const settings = await Settings.load();
  const known = knownEntry(settings, kind, value);
  if (known) return { kind, value, hash: kind === "hash" ? value : undefined, known: known.note || "Indicateur connu" };
  if (!settings.vtApiKey) {
    throw new LookupError("Clé API VirusTotal manquante (voir les paramètres de l'extension)", "nokey");
  }
  purgeCacheThrottled(settings.cacheHours);

  // Files keep their historical "vt:<hash>" key; other kinds are prefixed.
  const cacheKey = VT_CACHE_PREFIX + (kind === "hash" ? value : `${kind}:${value}`);
  const cached = (await ext.storage.local.get(cacheKey))[cacheKey];
  const hours = (d) => (d.found ? settings.cacheHours : Math.min(settings.cacheHours, NOT_FOUND_CACHE_HOURS));
  if (cached && isFresh(cached, hours(cached.data))) return { kind, value, ...cached.data };

  await vtSlot(settings.vtPerMinute);
  const data = vtSummary(kind, value, await fetchVt(kind, value, settings));
  if (hours(data) > 0) await ext.storage.local.set({ [cacheKey]: { ts: Date.now(), data } });
  return data;
}

/** Deduplicates concurrent lookups of the same indicator. */
function vtLookupOnce(kind, value) {
  const key = `vt:${kind}:${value}`;
  if (!inflight.has(key)) inflight.set(key, vtLookup(kind, value).finally(() => inflight.delete(key)));
  return inflight.get(key);
}

/** Validates a VirusTotal key with the report of the EICAR test file (one request). */
async function testVtKey(vtApiKey) {
  const eicar = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
  await fetchVt("hash", eicar, { vtApiKey });
}

/* -------------------------------------------------------------------------- */
/* Extra sources (on demand)                                                  */
/* -------------------------------------------------------------------------- */

/*
 * Each source answers { source, status, verdict, level, fields, link }:
 * status "found" | "notfound" | "error" | "off", a one-line verdict, a risk
 * level for the colour (or null), [label, value] detail rows and a report link.
 */

async function getJson(url, init) {
  const res = await fetch(url, init);
  const body = await res.json().catch(() => ({}));
  return { res, body };
}

const day = (t) => (t ? new Date(t).toLocaleDateString() : undefined);

async function malwareBazaar(hash, { abuseChKey }) {
  const source = "MalwareBazaar";
  if (!abuseChKey) return { source, status: "off", verdict: "Clé abuse.ch manquante (paramètres)" };
  const { res, body } = await getJson("https://mb-api.abuse.ch/api/v1/", {
    method: "POST",
    headers: { "Auth-Key": abuseChKey, "Content-Type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ query: "get_info", hash }),
  });
  if (!res.ok) throw new LookupError(`MalwareBazaar : HTTP ${res.status}`);
  if (body.query_status === "hash_not_found") return { source, status: "notfound", verdict: "Inconnu de MalwareBazaar" };
  if (body.query_status !== "ok") throw new LookupError(`MalwareBazaar : ${body.query_status}`);
  const d = body.data?.[0] ?? {};
  return {
    source,
    status: "found",
    level: "high",
    verdict: `Malware répertorié${d.signature ? ` : ${d.signature}` : ""}`,
    fields: [
      ["Fichier", d.file_name],
      ["Type", d.file_type],
      ["Tags", d.tags?.join(", ")],
      ["Vu le", day(d.first_seen)],
    ],
    link: `https://bazaar.abuse.ch/sample/${encodeURIComponent(d.sha256_hash || hash)}/`,
  };
}

async function greyNoise(ip, { greynoiseEnabled, greynoiseKey }) {
  const source = "GreyNoise";
  if (!greynoiseEnabled) return { source, status: "off", verdict: "Désactivé (paramètres)" };
  const { res, body } = await getJson(`https://api.greynoise.io/v3/community/${encodeURIComponent(ip)}`, {
    headers: { Accept: "application/json", ...(greynoiseKey ? { key: greynoiseKey } : {}) },
  });
  const link = `https://viz.greynoise.io/ip/${encodeURIComponent(ip)}`;
  if (res.status === 404) return { source, status: "notfound", verdict: "Jamais vu en train de scanner Internet", link };
  if (res.status === 429) throw new LookupError("GreyNoise : limite quotidienne atteinte (ajoutez une clé)", "quota");
  if (!res.ok) throw new LookupError(`GreyNoise : ${body.message || `HTTP ${res.status}`}`);
  let verdict;
  let level;
  if (body.riot) {
    verdict = `Service légitime connu${body.name ? ` : ${body.name}` : ""}`;
    level = "clean";
  } else if (body.classification === "malicious") {
    verdict = "Scanner malveillant";
    level = "high";
  } else if (body.classification === "benign") {
    verdict = `Scanner bénin${body.name ? ` : ${body.name}` : ""}`;
    level = "low";
  } else {
    verdict = body.noise ? "Bruit de scan Internet" : "Non observé";
    level = body.noise ? "medium" : null;
  }
  return { source, status: "found", verdict, level, fields: [["Vu le", day(body.last_seen)]], link };
}

const OTX_SECTIONS = { ip: "IPv4", hash: "file", domain: "domain", url: "url" };

async function otx(kind, value, { otxEnabled, otxKey }) {
  const source = "AlienVault OTX";
  if (!otxEnabled) return { source, status: "off", verdict: "Désactivé (paramètres)" };
  const section = kind === "ip" && value.includes(":") ? "IPv6" : OTX_SECTIONS[kind];
  const { res, body } = await getJson(
    `https://otx.alienvault.com/api/v1/indicators/${section}/${encodeURIComponent(value)}/general`,
    { headers: { Accept: "application/json", ...(otxKey ? { "X-OTX-API-KEY": otxKey } : {}) } },
  );
  const page = { ip: "ip", hash: "file", domain: "domain", url: "url" }[kind];
  const link = `https://otx.alienvault.com/indicator/${page}/${encodeURIComponent(value)}`;
  if (res.status === 404) return { source, status: "notfound", verdict: "Aucun pulse", link };
  if (res.status === 429) throw new LookupError("OTX : trop de requêtes, réessayez plus tard", "quota");
  if (!res.ok) throw new LookupError(`OTX : HTTP ${res.status}`);
  const count = body.pulse_info?.count ?? 0;
  const names = (body.pulse_info?.pulses ?? []).map((p) => p.name).filter(Boolean).slice(0, 3);
  return {
    source,
    status: count ? "found" : "notfound",
    verdict: count ? `${count} pulse${count > 1 ? "s" : ""} de menace` : "Aucun pulse",
    level: count >= 5 ? "medium" : count ? "low" : null,
    fields: names.length ? [["Pulses", names.join(" · ")]] : [],
    link,
  };
}

/** Results of the extra sources that apply to an indicator, cached like the main lookups. */
async function enrich(kind, value) {
  const settings = await Settings.load();
  const known = knownEntry(settings, kind, value);
  if (known) return [];
  const tasks = [];
  if (kind === "hash") tasks.push(["mb", () => malwareBazaar(value, settings)]);
  if (kind === "ip" && !IpUtils.isPrivate(value)) tasks.push(["gn", () => greyNoise(value, settings)]);
  if (kind !== "ip" || !IpUtils.isPrivate(value)) tasks.push(["otx", () => otx(kind, value, settings)]);

  return Promise.all(
    tasks.map(async ([id, run]) => {
      const cacheKey = `${ENRICH_CACHE_PREFIX}${id}:${kind}:${value}`;
      const cached = (await ext.storage.local.get(cacheKey))[cacheKey];
      const hours = (d) => (d.status === "found" ? settings.cacheHours : Math.min(settings.cacheHours, NOT_FOUND_CACHE_HOURS));
      if (cached && isFresh(cached, hours(cached.data))) return cached.data;
      try {
        const data = await run();
        if (data.status !== "off" && hours(data) > 0) await ext.storage.local.set({ [cacheKey]: { ts: Date.now(), data } });
        return data;
      } catch (err) {
        return { source: { mb: "MalwareBazaar", gn: "GreyNoise", otx: "AlienVault OTX" }[id], status: "error", verdict: err.message };
      }
    }),
  );
}

function enrichOnce(kind, value) {
  const key = `src:${kind}:${value}`;
  if (!inflight.has(key)) inflight.set(key, enrich(kind, value).finally(() => inflight.delete(key)));
  return inflight.get(key);
}

/* -------------------------------------------------------------------------- */
/* Cache                                                                      */
/* -------------------------------------------------------------------------- */

function isFresh(entry, cacheHours) {
  return Boolean(entry) && Date.now() - entry.ts < cacheHours * 3600e3;
}

const isCacheKey = (k) => CACHE_PREFIXES.some((p) => k.startsWith(p));

/** Removes cache entries older than `cacheHours` (all of them with 0). */
async function purgeCache(cacheHours) {
  const all = await ext.storage.local.get(null);
  const expired = Object.keys(all).filter((k) => isCacheKey(k) && !isFresh(all[k], cacheHours));
  if (expired.length) await ext.storage.local.remove(expired);
}

let lastPurge = 0;

/** Expired entries are never read again; drop them at most once an hour. */
function purgeCacheThrottled(cacheHours) {
  if (Date.now() - lastPurge < CACHE_PURGE_INTERVAL_MS) return;
  lastPurge = Date.now();
  purgeCache(cacheHours).catch((err) => console.error("Cache purge failed:", err));
}

/* -------------------------------------------------------------------------- */
/* Authorized sites (inline badges)                                           */
/* -------------------------------------------------------------------------- */

// Registration and injection are read-modify-write sequences: run them one at a time.
let sitesQueue = Promise.resolve();

function enqueueSites(task) {
  sitesQueue = sitesQueue.catch(() => {}).then(task);
  return sitesQueue;
}

/** Registers the content script on exactly the authorized sites. */
async function syncContentScript() {
  const matches = await Sites.list();
  const [current] = await ext.scripting.getRegisteredContentScripts({ ids: [CONTENT_SCRIPT.id] });
  if (!matches.length) {
    if (current) await ext.scripting.unregisterContentScripts({ ids: [CONTENT_SCRIPT.id] });
    return;
  }
  if (!current) {
    await ext.scripting.registerContentScripts([
      { ...CONTENT_SCRIPT, matches, runAt: "document_idle", persistAcrossSessions: true },
    ]);
  } else {
    const same = (a = [], b = []) => a.length === b.length && a.every((x) => b.includes(x));
    // A registration persisted by an older version may also list other files.
    if (!same(current.matches, matches) || !same(current.js, CONTENT_SCRIPT.js) || !same(current.css, CONTENT_SCRIPT.css)) {
      await ext.scripting.updateContentScripts([
        { id: CONTENT_SCRIPT.id, matches, js: CONTENT_SCRIPT.js, css: CONTENT_SCRIPT.css },
      ]);
    }
  }
}

/** Starts the content script in already open tabs of newly authorized sites. */
async function injectIntoOpenTabs(origins) {
  const patterns = origins.filter((o) => !Sites.API_ORIGINS.includes(o));
  if (!patterns.length) return;
  const tabs = await ext.tabs.query({ url: patterns });
  await Promise.allSettled(
    tabs.map(async ({ id: tabId }) => {
      const [probe] = await ext.scripting.executeScript({
        target: { tabId },
        func: () => globalThis.__abipdbContent === true,
      });
      if (probe?.result) return;
      await ext.scripting.insertCSS({ target: { tabId }, files: CONTENT_SCRIPT.css });
      await ext.scripting.executeScript({ target: { tabId }, files: CONTENT_SCRIPT.js });
    }),
  );
}

function enableSites(origins) {
  return enqueueSites(async () => {
    await syncContentScript();
    await injectIntoOpenTabs(origins);
  });
}

// Granted from the popup, the settings or the browser's own site-access UI.
ext.permissions.onAdded.addListener(({ origins = [] }) => enableSites(origins));
ext.permissions.onRemoved.addListener(() => enqueueSites(syncContentScript));

/* -------------------------------------------------------------------------- */
/* Context menu                                                               */
/* -------------------------------------------------------------------------- */

// Selected text waiting for the popup, which asks for it when it opens.
let pendingLookup = null;

ext.contextMenus.onClicked.addListener((info) => {
  if (info.menuItemId !== MENU_ID) return;
  const text = info.selectionText?.trim();
  if (!text) return;
  pendingLookup = text;

  // Firefox only allows openPopup() synchronously within the user action, so
  // nothing may be awaited before it. Older Chromium versions lack it.
  let opening;
  try {
    opening = Promise.resolve(action.openPopup());
  } catch (err) {
    opening = Promise.reject(err);
  }
  opening.catch(() => {
    pendingLookup = null;
    const ioc = Ioc.classify(text);
    if (ioc) ext.tabs.create({ url: Ioc.links.main(ioc.kind, ioc.value)[1] });
  });
});

/* -------------------------------------------------------------------------- */
/* Setup and messages                                                         */
/* -------------------------------------------------------------------------- */

async function setup() {
  await ext.contextMenus.removeAll();
  ext.contextMenus.create({ id: MENU_ID, title: "Analyser « %s » avec Vigie", contexts: ["selection"] });
  action.setBadgeBackgroundColor({ color: "#ff6b8b" });
  action.setBadgeTextColor({ color: "#2a0a14" });
  await enqueueSites(syncContentScript);
  await purgeCache((await Settings.load()).cacheHours);
}

ext.runtime.onInstalled.addListener(setup);
ext.runtime.onStartup.addListener(setup);

/** Replies with `{ ok: true, ...result }` or `{ ok: false, error, code }`. */
function reply(promise, sendResponse) {
  promise.then(
    (result) => sendResponse({ ok: true, ...result }),
    (err) => sendResponse({ ok: false, error: err.message, code: err.code }),
  );
  return true;
}

ext.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  switch (msg?.type) {
    case "lookup":
      return reply(
        lookupOnce(msg.ip, { manual: Boolean(msg.manual) }).then((data) => ({ data })),
        sendResponse,
      );
    case "vtLookup": {
      // { kind, value }; { hash } from 2.0 pages still open during an update.
      const kind = msg.kind ?? "hash";
      return reply(vtLookupOnce(kind, msg.value ?? msg.hash).then((data) => ({ data })), sendResponse);
    }
    case "enrich":
      return reply(enrichOnce(msg.kind, msg.value).then((sources) => ({ sources })), sendResponse);
    case "testVtKey":
      return reply(testVtKey(msg.apiKey), sendResponse);
    case "testKey":
      return reply(
        testKey(msg.apiKey).then((quota) => ({ quota })),
        sendResponse,
      );
    case "clearCache":
      return reply(purgeCache(0), sendResponse);
    case "enableSites":
      return reply(enableSites(msg.origins ?? []), sendResponse);
    case "takePendingLookup":
      sendResponse({ ok: true, text: pendingLookup });
      pendingLookup = null;
      return false;
    case "pageStats":
      // Number of IPs above the alert threshold on that tab, on the toolbar icon.
      if (sender.tab?.id !== undefined) {
        action.setBadgeText({ tabId: sender.tab.id, text: msg.alerts > 0 ? String(msg.alerts) : "" });
      }
      return false;
    default:
      return false;
  }
});
