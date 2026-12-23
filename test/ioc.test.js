import assert from "node:assert/strict";
import { describe, it } from "node:test";
import "../src/shared/ip.js";
import "../src/shared/ioc.js";

const { Ioc } = globalThis;

const MD5 = "44d88612fea8a8f36de82e1278abb02f";
const SHA1 = "3395856ce81f2b7382dee72602f798b642f14140";
const SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

describe("Ioc.hashType", () => {
  it("recognizes MD5, SHA-1 and SHA-256 by length", () => {
    assert.equal(Ioc.hashType(MD5), "MD5");
    assert.equal(Ioc.hashType(SHA1), "SHA-1");
    assert.equal(Ioc.hashType(SHA256.toUpperCase()), "SHA-256");
  });

  it("rejects other lengths, non-hex and placeholders", () => {
    assert.equal(Ioc.hashType(SHA256 + SHA256), null); // SHA-512 length
    assert.equal(Ioc.hashType("g".repeat(32)), null);
    assert.equal(Ioc.hashType("0".repeat(64)), null);
    assert.equal(Ioc.hashType("1234567890".repeat(4)), null); // digits only
    assert.equal(Ioc.hashType(undefined), null);
  });
});

describe("Ioc.findHashes", () => {
  it("finds every hash once, lowercased, in order", () => {
    const text = `File ${SHA256.toUpperCase()} (md5: ${MD5}) sha1=${SHA1}\nagain ${SHA256}`;
    assert.deepEqual(Ioc.findHashes(text), [SHA256, MD5, SHA1]);
  });

  it("ignores hex glued to other characters or longer runs", () => {
    assert.deepEqual(Ioc.findHashes(`x${MD5} ${MD5}g ${SHA256}ab ${"a1".repeat(64)}`), []);
  });

  it("ignores GUIDs and placeholders", () => {
    assert.deepEqual(Ioc.findHashes("6f9619ff-8b86-d011-b42d-00cf4fc964ff 00000000000000000000000000000000"), []);
  });

  it("handles empty input", () => {
    assert.deepEqual(Ioc.findHashes(""), []);
    assert.deepEqual(Ioc.findHashes(null), []);
  });
});

describe("Ioc.classify", () => {
  it("prefers a hash, then an IP", () => {
    assert.deepEqual(Ioc.classify(` ${MD5.toUpperCase()} from 8.8.8.8`), { kind: "hash", value: MD5 });
    assert.deepEqual(Ioc.classify("src=203.0.113.7"), { kind: "ip", value: "203.0.113.7" });
    assert.equal(Ioc.classify("nothing here"), null);
  });
});

describe("Ioc.vtLevel", () => {
  it("maps detections to the risk scale", () => {
    assert.equal(Ioc.vtLevel({ malicious: 0, suspicious: 0 }), "clean");
    assert.equal(Ioc.vtLevel({ malicious: 0, suspicious: 2 }), "low");
    assert.equal(Ioc.vtLevel({ malicious: 2 }), "low");
    assert.equal(Ioc.vtLevel({ malicious: 3 }), "medium");
    assert.equal(Ioc.vtLevel({ malicious: 10 }), "high");
    assert.equal(Ioc.vtLevel(), "clean");
  });
});

describe("Ioc.links", () => {
  it("builds VirusTotal and AbuseIPDB links", () => {
    assert.equal(Ioc.links.vtFile(MD5), `https://www.virustotal.com/gui/file/${MD5}`);
    assert.equal(Ioc.links.vtIp("8.8.8.8"), "https://www.virustotal.com/gui/ip-address/8.8.8.8");
    assert.equal(Ioc.links.abuseIp("2001:db8::1"), "https://www.abuseipdb.com/check/2001%3Adb8%3A%3A1");
  });
});

describe("Ioc.findUrls and Ioc.findDomains", () => {
  const text = "Lien : https://evil-login.example.com/path?a=1). Expéditeur bob@phish.co.uk, " +
    "pièces report.pdf run.ps1 main.py README.md, voir (https://www.example.org/x), 8.8.8.8 et sub.domain.fr.";

  it("finds URLs without the trailing punctuation", () => {
    assert.deepEqual(Ioc.findUrls(text), ["https://evil-login.example.com/path?a=1", "https://www.example.org/x"]);
  });

  it("finds domains, including URL hosts and e-mail domains, but not file names", () => {
    assert.deepEqual(Ioc.findDomains(text), ["evil-login.example.com", "www.example.org", "phish.co.uk", "sub.domain.fr"]);
  });
});

describe("Ioc.refang and Ioc.defang", () => {
  it("refangs the usual notations", () => {
    assert.equal(Ioc.refang("hxxps://evil[.]com/a and 1.2.3[.]4, x(.)ru, y [dot] fr, 2001[:]db8[:][:]1"),
      "https://evil.com/a and 1.2.3.4, x.ru, y.fr, 2001:db8::1");
  });

  it("defangs by kind", () => {
    assert.equal(Ioc.defang("https://evil.example.com/a.b", "url"), "hxxps://evil[.]example[.]com/a.b");
    assert.equal(Ioc.defang("203.0.113.7", "ip"), "203[.]0[.]113[.]7");
    assert.equal(Ioc.defang("2001:db8::1", "ip"), "2001[:]db8[:][:]1");
    assert.equal(Ioc.defang("evil.com", "domain"), "evil[.]com");
    assert.equal(Ioc.defang(MD5, "hash"), MD5);
  });

  it("round-trips", () => {
    for (const [v, k] of [["https://a.b.com/x?y=1", "url"], ["9.9.9.9", "ip"], ["x.y.fr", "domain"]]) {
      assert.equal(Ioc.refang(Ioc.defang(v, k)), v);
    }
  });
});

describe("Ioc.classify (domains and URLs)", () => {
  it("recognizes defanged URLs and domains", () => {
    assert.deepEqual(Ioc.classify("hxxp://x[.]ru/a"), { kind: "url", value: "http://x.ru/a" });
    assert.deepEqual(Ioc.classify("evil[.]com"), { kind: "domain", value: "evil.com" });
  });
});
