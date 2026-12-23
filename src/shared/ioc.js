/**
 * Indicators of compromise other than IPs (file hashes, domains, URLs),
 * defanging, classification of user input and links to the reputation
 * services. Shared by the background, content script and popup; depends on
 * IpUtils for addresses.
 */
globalThis.Ioc = (() => {
  /** Hash type by length of its hexadecimal form. */
  const HASH_TYPES = { 32: "MD5", 40: "SHA-1", 64: "SHA-256" };

  /**
   * Standalone runs of 32, 40 or 64 hex digits: a longer run (a SHA-512, a
   * token) or one glued to letters/digits is not a hash of a supported type.
   */
  const HASH_REGEX = /(?<![0-9a-z])(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})(?![0-9a-z])/gi;

  /**
   * Hex strings that look like hashes but never are: a single repeated digit
   * (placeholders such as 000…0) or digits only (counters, timestamps).
   */
  function isNoise(hex) {
    return /^(.)\1+$/.test(hex) || /^\d+$/.test(hex);
  }

  function hashType(value) {
    const hex = String(value ?? "").trim();
    if (!/^[0-9a-f]+$/i.test(hex) || isNoise(hex)) return null;
    return HASH_TYPES[hex.length] ?? null;
  }

  const enc = encodeURIComponent;

  /**
   * Top-level domains recognized in free text. Deliberately a list rather than
   * "any letters": file names (report.pdf, run.ps1, main.py, README.md) must
   * not pass for domains, so TLDs that double as common file extensions
   * (.zip, .mov, .sh, .py, .md, .rs, .pl) are left out.
   */
  const TLDS = (
    "com net org info biz edu gov mil int io co ai app dev xyz top site online club shop store live pro me tv cc " +
    "ws la to gs icu buzz cyou monster rest cam click link work fun space website tech cloud host win bid loan " +
    "download stream review trade date party science men gq ml cf ga tk su ru cn ua by kz uz de fr uk eu nl be ch at " +
    "it es pt cz sk ro hu bg gr se no dk fi ie is lt lv ee si hr ba lu li mc us ca au nz jp kr in br mx ar cl " +
    "co pe ve tr ir iq il sa ae qa kw za ng ke eg ma dz tn vn th id my sg hk tw ph pk bd lk np onion"
  ).split(" ");
  const DOMAIN_REGEX = new RegExp(
    String.raw`(?<![\w.-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:${[...new Set(TLDS)].join("|")})(?![\w-]|\.[a-z0-9])`,
    "gi",
  );
  const URL_REGEX = /\bhttps?:\/\/[^\s<>"'`]+/gi;

  /** URL without the punctuation that usually ends the sentence around it. */
  function trimUrl(url) {
    let u = url.replace(/[.,;:!?]+$/, "");
    // Drop a closing bracket only when it has no opening partner in the URL.
    for (const [open, close] of ["()", "[]", "{}"]) {
      while (u.endsWith(close) && u.split(open).length < u.split(close).length) u = u.slice(0, -1);
    }
    return u;
  }

  function hostOf(url) {
    try {
      return new URL(url).hostname.toLowerCase();
    } catch {
      return null;
    }
  }

  return {
    hashType,

    /** Every MD5 / SHA-1 / SHA-256 of a text, lowercased, without duplicates, in order. */
    findHashes(text) {
      const hashes = new Set();
      for (const [candidate] of String(text ?? "").matchAll(HASH_REGEX)) {
        const hex = candidate.toLowerCase();
        if (hashType(hex)) hashes.add(hex);
      }
      return [...hashes];
    },

    /** Every http(s) URL of a text, without duplicates, in order. */
    findUrls(text) {
      const urls = new Set();
      for (const [candidate] of String(text ?? "").matchAll(URL_REGEX)) {
        const url = trimUrl(candidate);
        if (hostOf(url)) urls.add(url);
      }
      return [...urls];
    },

    /** Every domain name of a text (hosts of its URLs included), lowercased, without duplicates. */
    findDomains(text) {
      const domains = new Set();
      for (const url of this.findUrls(text)) {
        const host = hostOf(url);
        if (host && !IpUtils.isValid(host.replace(/^\[|\]$/g, ""))) domains.add(host);
      }
      for (const [candidate] of String(text ?? "").matchAll(DOMAIN_REGEX)) domains.add(candidate.toLowerCase());
      return [...domains];
    },

    hostOf,

    /**
     * Undoes the usual defanging (hxxp, [.], (.), [dot], [:], [://]) so that
     * indicators pasted from tickets and reports are recognized.
     */
    refang(text) {
      return String(text ?? "")
        .replace(/\bhxxp(s?)/gi, "http$1")
        .replace(/\[:\/\/\]/g, "://")
        .replace(/\s?(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))\s?/gi, ".")
        .replace(/\[:\]/g, ":");
    },

    /**
     * Indicator made non-clickable for tickets: hxxp scheme, "[.]" in hosts,
     * domains and IPv4 addresses, "[:]" in IPv6 addresses. Hashes are left as is.
     */
    defang(value, kind) {
      const v = String(value ?? "");
      if (kind === "hash") return v;
      if (kind === "ip") return v.includes(":") ? v.replace(/:/g, "[:]") : v.replace(/\./g, "[.]");
      if (kind === "url") {
        const m = /^([a-z][a-z0-9+.-]*):\/\/([^/?#]*)(.*)$/is.exec(v);
        if (!m) return v.replace(/\./g, "[.]");
        return `${m[1].replace(/^http/i, "hxxp")}://${m[2].replace(/\./g, "[.]")}${m[3]}`;
      }
      return v.replace(/\./g, "[.]");
    },

    /**
     * What the user typed or selected: { kind: "hash" | "url" | "ip" |
     * "domain", value } for the first indicator found in that order of
     * priority, or null. Defanged input is accepted.
     */
    classify(text) {
      const clean = this.refang(text);
      const [hash] = this.findHashes(clean);
      if (hash) return { kind: "hash", value: hash };
      const [url] = this.findUrls(clean);
      if (url) return { kind: "url", value: url };
      const ip = IpUtils.find(clean);
      if (ip) return { kind: "ip", value: ip };
      const [domain] = this.findDomains(clean);
      return domain ? { kind: "domain", value: domain } : null;
    },

    /** Indicators handled by VirusTotal (everything but IPs, which go to AbuseIPDB). */
    isVtKind: (kind) => kind === "hash" || kind === "domain" || kind === "url",

    /**
     * VirusTotal verdict level from the engine counts, on the same scale as
     * the IP score: clean, low (1-2 engines or suspicious only), medium (3-9),
     * high (10+).
     */
    vtLevel({ malicious = 0, suspicious = 0 } = {}) {
      if (malicious >= 10) return "high";
      if (malicious >= 3) return "medium";
      if (malicious > 0 || suspicious > 0) return "low";
      return "clean";
    },

    links: {
      vtFile: (hash) => `https://www.virustotal.com/gui/file/${enc(hash)}`,
      vtIp: (ip) => `https://www.virustotal.com/gui/ip-address/${enc(ip)}`,
      vtDomain: (domain) => `https://www.virustotal.com/gui/domain/${enc(domain)}`,
      vtUrl: (url) => `https://www.virustotal.com/gui/search/${enc(url)}`,
      abuseIp: (ip) => `https://www.abuseipdb.com/check/${enc(ip)}`,
      urlscanDomain: (domain) => `https://urlscan.io/domain/${enc(domain)}`,

      /** [label, url] of the main report for an indicator. */
      main(kind, value) {
        if (kind === "ip") return ["AbuseIPDB", this.abuseIp(value)];
        if (kind === "domain") return ["VirusTotal", this.vtDomain(value)];
        if (kind === "url") return ["VirusTotal", this.vtUrl(value)];
        return ["VirusTotal", this.vtFile(value)];
      },

      /** Every [label, url] report link for an indicator, main one first. */
      all(kind, value) {
        const links = [this.main(kind, value)];
        if (kind === "ip") links.push(["VirusTotal", this.vtIp(value)]);
        const host = kind === "domain" ? value : kind === "url" ? hostOf(value) : null;
        if (host && !IpUtils.isValid(host)) links.push(["urlscan.io", this.urlscanDomain(host)]);
        return links;
      },
    },
  };
})();
