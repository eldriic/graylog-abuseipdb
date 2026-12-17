/**
 * Sites the user authorized for inline badges (Graylog or any other tool). The
 * extension has no standing access to web pages: each site is granted as an
 * optional host permission, and the content script only runs on those origins.
 * Other pages are only read when the user opens the popup on them (activeTab).
 */
globalThis.Sites = {
  /** Required host permissions of the lookup services, never analyzed sites. */
  API_ORIGINS: [
    "https://api.abuseipdb.com/*",
    "https://ipwho.is/*",
    "https://www.virustotal.com/*",
    "https://mb-api.abuse.ch/*",
    "https://api.greynoise.io/*",
    "https://otx.alienvault.com/*",
  ],

  /**
   * Match pattern covering the site of a URL ("https://graylog.example/*"), or
   * null for anything but http(s). The scheme defaults to https; the port is
   * dropped because match patterns do not support it.
   */
  patternFor(input) {
    const raw = String(input ?? "").trim();
    if (!raw) return null;
    let url;
    try {
      url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
    } catch {
      return null;
    }
    if (!["http:", "https:"].includes(url.protocol) || !url.hostname) return null;
    return `${url.protocol}//${url.hostname}/*`;
  },

  /** Human-readable form of a match pattern. */
  label(pattern) {
    if (pattern === "<all_urls>" || /^\*:\/\/\*\/\*$/.test(pattern)) return "Tous les sites";
    return pattern.replace(/\/\*$/, "");
  },

  /** Match patterns of the authorized sites. */
  async list() {
    const { origins = [] } = await ext.permissions.getAll();
    return origins.filter((o) => !this.API_ORIGINS.includes(o)).sort();
  },
};
