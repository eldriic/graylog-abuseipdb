/**
 * Known indicators: IPs, IPv4 ranges, hashes and domains the analyst marked as
 * legitimate (company VPN, internal tools…). They are never looked up, never
 * raise an alert, and show their note instead of a score.
 *
 * The list is plain text, one indicator per line, with an optional note after
 * "#":
 *
 *   203.0.113.0/24   # VPN sortant
 *   intranet.exemple.fr
 *   44d88612fea8a8f36de82e1278abb02f  # outil de test interne
 *
 * A domain also covers its subdomains; depends on IpUtils and Ioc.
 */
globalThis.Known = (() => {
  function v4ToInt(ip) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
    if (!m) return null;
    const o = m.slice(1).map(Number);
    if (o.some((x) => x > 255)) return null;
    return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  }

  /** One line of the list as an entry, or null for blank, comment-only or unrecognized lines. */
  function parseLine(line) {
    const [raw, ...rest] = line.split("#");
    const value = Ioc.refang(raw).trim().toLowerCase();
    const note = rest.join("#").trim();
    if (!value) return null;

    const cidr = /^([\d.]+)\/(\d{1,2})$/.exec(value);
    if (cidr) {
      const base = v4ToInt(cidr[1]);
      const bits = Number(cidr[2]);
      if (base === null || bits > 32) return null;
      const mask = bits ? (~0 << (32 - bits)) >>> 0 : 0;
      return { kind: "cidr", net: (base & mask) >>> 0, mask, value, note };
    }
    if (IpUtils.isValid(value)) return { kind: "ip", value, note };
    if (Ioc.hashType(value)) return { kind: "hash", value, note };
    const host = /^https?:\/\//.test(value) ? Ioc.hostOf(value) : value;
    if (host && /^[a-z0-9.-]+\.[a-z]{2,}$/.test(host)) return { kind: "domain", value: host.replace(/^\*\./, ""), note };
    return null;
  }

  return {
    parse(text) {
      return String(text ?? "")
        .split(/\r?\n/)
        .map(parseLine)
        .filter(Boolean);
    },

    /**
     * The matching entry ({ value, note }) of an indicator, or null. A URL is
     * known when its host is; a domain when it or a parent domain is listed.
     */
    match(entries, kind, value) {
      const v = String(value ?? "").toLowerCase();
      if (kind === "ip") {
        const n = v4ToInt(v);
        return (
          entries.find((e) => (e.kind === "ip" && e.value === v) || (e.kind === "cidr" && n !== null && ((n & e.mask) >>> 0) === e.net)) ??
          null
        );
      }
      if (kind === "hash") return entries.find((e) => e.kind === "hash" && e.value === v) ?? null;
      const host = kind === "url" ? Ioc.hostOf(v) : v;
      if (!host) return null;
      if (IpUtils.isValid(host)) return this.match(entries, "ip", host);
      return entries.find((e) => e.kind === "domain" && (host === e.value || host.endsWith(`.${e.value}`))) ?? null;
    },

    /** The list with one more line for an indicator (unchanged when already known). */
    add(text, value, note = "") {
      const list = String(text ?? "").replace(/\s+$/, "");
      if (this.parse(list).some((e) => e.value === String(value).toLowerCase())) return list;
      const line = note ? `${value}  # ${note}` : value;
      return list ? `${list}\n${line}` : line;
    },
  };
})();
