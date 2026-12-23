/**
 * Export of the popup results: plain lists for the clipboard (optionally
 * defanged), ticket summary, CSV files.
 */
globalThis.IpExport = (() => {
  const valueOf = (d) => d.value ?? d.hash ?? d.ip;
  const kindOf = (d) => d.kind ?? (d.ip !== undefined ? "ip" : "hash");
  const TYPE_LABELS = { domain: "domaine", url: "URL", ip: "IP" };
  const typeOf = (d) => (kindOf(d) === "hash" ? Ioc.hashType(valueOf(d)) : TYPE_LABELS[kindOf(d)]);
  const iso = (ms) => ms && new Date(ms).toISOString();

  const IP_COLUMNS = [
    ["ip", (d) => d.ip],
    ["statut", (d) => (d.known ? "connu" : d.error ? "erreur" : d.private ? "privée" : "ok")],
    ["score", (d) => d.score],
    ["signalements", (d) => d.totalReports],
    ["sources", (d) => d.distinctUsers],
    ["pays", (d) => d.countryCode],
    ["region", (d) => d.region],
    ["ville", (d) => d.city],
    ["isp", (d) => d.isp],
    ["asn", (d) => d.asn && `AS${d.asn}`],
    ["domaine", (d) => d.domain],
    ["usage", (d) => d.usageType],
    ["tor", (d) => d.isTor],
    ["whitelist", (d) => d.isWhitelisted],
    ["dernier_signalement", (d) => d.lastReportedAt],
    ["note", (d) => d.known],
    ["erreur", (d) => d.error],
  ];

  /** Hashes, domains and URLs (VirusTotal results). */
  const VT_COLUMNS = [
    ["indicateur", valueOf],
    ["type", typeOf],
    ["statut", (d) => (d.known ? "connu" : d.error ? "erreur" : d.found === false ? "inconnu" : d.found ? "ok" : "non analysé")],
    ["malveillant", (d) => d.malicious],
    ["suspect", (d) => d.suspicious],
    ["moteurs", (d) => d.engines],
    ["menace", (d) => d.threat],
    ["nom", (d) => d.name || d.title],
    ["categories", (d) => d.categories],
    ["type_fichier", (d) => d.fileType],
    ["taille", (d) => d.size],
    ["signataire", (d) => d.signer],
    ["premiere_soumission", (d) => iso(d.firstSeen)],
    ["derniere_analyse", (d) => iso(d.lastAnalysis)],
    ["sha256", (d) => d.sha256],
    ["lien_virustotal", (d) => Ioc.links.main(kindOf(d), valueOf(d))[1]],
    ["note", (d) => d.known],
    ["erreur", (d) => d.error],
  ];

  /**
   * One CSV cell. Text starting with a formula character is prefixed with an
   * apostrophe so spreadsheets do not evaluate it (CSV injection).
   */
  function cell(value) {
    if (value === undefined || value === null) return "";
    let s = typeof value === "boolean" ? (value ? "oui" : "non") : String(value);
    if (typeof value === "string" && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
    return /[";\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }

  /**
   * Semicolon-separated CSV with a UTF-8 BOM, the format spreadsheets expect
   * in French locales.
   */
  function csv(columns, results) {
    const lines = [
      columns.map(([name]) => name).join(";"),
      ...results.map((d) => columns.map(([, get]) => cell(get(d))).join(";")),
    ];
    return `﻿${lines.join("\r\n")}\r\n`;
  }

  /** One-line verdict of a result, as written in a ticket. */
  function verdict(d) {
    if (d.known) return d.known === "Indicateur connu" ? "connu" : `connu (${d.known})`;
    if (d.error) return `non analysé (${d.error})`;
    if (kindOf(d) === "ip") {
      if (d.private) return "adresse privée";
      const place = [d.city, d.countryCode].filter(Boolean).join(", ");
      return [`AbuseIPDB ${d.score} %`, place, d.isTor && "TOR", d.isp].filter(Boolean).join(" · ");
    }
    if (d.found === false) return "inconnu de VirusTotal";
    if (!d.found) return "non analysé";
    const label = d.threat || d.name || d.title || d.categories;
    return [`VirusTotal ${d.malicious}/${d.engines}`, label].filter(Boolean).join(" · ");
  }

  const show = (d, defang) => (defang ? Ioc.defang(valueOf(d), kindOf(d)) : valueOf(d));

  return {
    verdict,

    /** Public IPs that were looked up successfully, one per line. */
    toText(results, defang = false) {
      return results
        .filter((d) => !d.error && !d.private)
        .map((d) => show({ ...d, kind: "ip" }, defang))
        .join("\n");
    },

    toCsv(results) {
      return csv(IP_COLUMNS, results);
    },

    /** Every hash, domain or URL of a list, one per line. */
    valuesToText(results, defang = false) {
      return results.map((d) => show(d, defang)).join("\n");
    },

    hashesToText(results) {
      return this.valuesToText(results);
    },

    /** VirusTotal report link of every indicator, one per line. */
    vtLinksToText(results) {
      return results.map((d) => Ioc.links.main(kindOf(d), valueOf(d))[1]).join("\n");
    },

    /** CSV of VirusTotal results (hashes, domains, URLs). */
    hashesToCsv(results) {
      return csv(VT_COLUMNS, results);
    },

    /**
     * Plain-text summary for a ticket: every indicator with its verdict, the
     * extra sources already looked up (`enrichments`: Map "kind:value" →
     * sources) and its report link; known indicators listed apart.
     */
    ticket({ hashes = [], net = [], ips = [], enrichments = new Map(), defang = true, page = "", now = new Date() }) {
      const date = now.toLocaleString("fr-FR", { dateStyle: "short", timeStyle: "short" });
      const lines = [`Analyse Vigie – ${date}${page ? ` – ${defang ? Ioc.defang(page, "domain") : page}` : ""}`];
      const known = [];

      const section = (title, results) => {
        known.push(...results.filter((d) => d.known));
        const rows = results.filter((d) => !d.known);
        if (!rows.length) return;
        lines.push("", `${title} (${rows.length})`);
        for (const d of rows) {
          const type = kindOf(d) === "hash" ? ` [${typeOf(d)}]` : "";
          lines.push(`- ${show(d, defang)}${type} — ${verdict(d)}`);
          for (const src of enrichments.get(`${kindOf(d)}:${valueOf(d)}`) ?? []) {
            if (src.status !== "off") lines.push(`    ${src.source} : ${src.verdict}`);
          }
          if (!d.private) lines.push(`    ${Ioc.links.main(kindOf(d), valueOf(d))[1]}`);
        }
      };

      section("Hashes", hashes);
      section("Domaines et URL", net);
      section("Adresses IP", ips);
      if (known.length) {
        lines.push("", `Indicateurs connus, non analysés (${known.length})`);
        for (const d of known) lines.push(`- ${show(d, defang)} — ${verdict(d)}`);
      }
      if (lines.length === 1) lines.push("", "Aucun indicateur.");
      return `${lines.join("\n")}\n`;
    },
  };
})();
