import assert from "node:assert/strict";
import { describe, it } from "node:test";
import "../src/popup/export.js";

const { IpExport } = globalThis;

const results = [
  { ip: "203.0.113.7", score: 88, totalReports: 12, distinctUsers: 5, countryCode: "FR", city: "Paris", isp: "=HYPERLINK(\"x\")", isTor: true, isWhitelisted: false },
  { ip: "198.51.100.1", score: 0, isp: "Acme; Inc", isTor: false, isWhitelisted: false },
  { ip: "10.0.0.4", private: true },
  { ip: "192.0.2.1", error: "AbuseIPDB: HTTP 429" },
];

describe("IpExport.toText", () => {
  it("lists successfully looked-up public IPs only", () => {
    assert.equal(IpExport.toText(results), "203.0.113.7\n198.51.100.1");
  });
});

describe("IpExport.toCsv", () => {
  const csv = IpExport.toCsv(results);
  const lines = csv.replace(/^﻿/, "").trimEnd().split("\r\n");

  it("starts with a BOM and a header", () => {
    assert.ok(csv.startsWith("﻿ip;statut;score;"));
    assert.equal(lines.length, results.length + 1);
  });

  it("neutralizes formulas and quotes separators", () => {
    assert.ok(lines[1].includes(`"'=HYPERLINK(""x"")"`));
    assert.ok(lines[2].includes('"Acme; Inc"'));
  });

  it("writes statuses and booleans in French", () => {
    assert.ok(lines[1].startsWith("203.0.113.7;ok;88;12;5;FR;;Paris;"));
    assert.ok(lines[1].includes(";oui;non;"));
    assert.ok(lines[3].startsWith("10.0.0.4;privée;"));
    assert.ok(lines[4].endsWith(";AbuseIPDB: HTTP 429"));
  });
});

describe("IpExport hashes", async () => {
  await import("../src/shared/ip.js");
  await import("../src/shared/ioc.js");
  const md5 = "44d88612fea8a8f36de82e1278abb02f";
  const sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
  const hashes = [
    { hash: sha256, found: true, malicious: 62, suspicious: 1, engines: 70, name: "eicar.com", threat: "virus.eicar/test" },
    { hash: md5, found: false },
  ];

  it("copies hashes and VirusTotal links one per line", () => {
    assert.equal(IpExport.hashesToText(hashes), `${sha256}\n${md5}`);
    assert.equal(
      IpExport.vtLinksToText(hashes),
      `https://www.virustotal.com/gui/file/${sha256}\nhttps://www.virustotal.com/gui/file/${md5}`,
    );
  });

  it("exports a CSV row per hash with its verdict", () => {
    const lines = IpExport.hashesToCsv(hashes).replace(/^﻿/, "").trim().split("\r\n");
    assert.equal(lines.length, 3);
    assert.match(lines[1], new RegExp(`^${sha256};SHA-256;ok;62;1;70;virus.eicar/test;eicar.com;`));
    assert.match(lines[2], new RegExp(`^${md5};MD5;inconnu;`));
  });
});

describe("IpExport.ticket", async () => {
  await import("../src/shared/ip.js");
  await import("../src/shared/ioc.js");
  const sha = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
  const input = {
    hashes: [{ kind: "hash", value: sha, hash: sha, found: true, malicious: 62, engines: 70, threat: "virus.eicar/test" }],
    net: [{ kind: "domain", value: "evil.example.com", found: false }],
    ips: [
      { ip: "203.0.113.7", score: 88, city: "Paris", countryCode: "FR", isTor: true },
      { ip: "10.0.0.4", private: true },
      { ip: "198.51.100.9", known: "VPN" },
    ],
    enrichments: new Map([[`hash:${sha}`, [{ source: "MalwareBazaar", status: "found", verdict: "Malware répertorié" }]]]),
    page: "edr.example.com",
    now: new Date("2026-12-17T13:05:00Z"),
  };

  it("lists every indicator with verdict, sources and link, defanged", () => {
    const text = IpExport.ticket(input);
    assert.match(text, /^Analyse Vigie – .* – edr\[\.\]example\[\.\]com\n/);
    assert.match(text, new RegExp(`- ${sha} \\[SHA-256\\] — VirusTotal 62/70 · virus.eicar/test\\n    MalwareBazaar : Malware répertorié\\n    https://www.virustotal.com/gui/file/${sha}`));
    assert.match(text, /- evil\[\.\]example\[\.\]com — inconnu de VirusTotal\n    https:\/\/www\.virustotal\.com\/gui\/domain\/evil\.example\.com/);
    assert.match(text, /- 203\[\.\]0\[\.\]113\[\.\]7 — AbuseIPDB 88 % · Paris, FR · TOR\n    https:\/\/www\.abuseipdb\.com\/check\/203\.0\.113\.7/);
    assert.match(text, /- 10\[\.\]0\[\.\]0\[\.\]4 — adresse privée\n(?! {4}http)/);
    assert.match(text, /Indicateurs connus, non analysés \(1\)\n- 198\[\.\]51\[\.\]100\[\.\]9 — connu \(VPN\)/);
  });

  it("keeps clickable values when defang is off", () => {
    assert.match(IpExport.ticket({ ...input, defang: false }), /- evil\.example\.com — /);
  });

  it("says so when there is nothing", () => {
    assert.match(IpExport.ticket({}), /Aucun indicateur\./);
  });
});
