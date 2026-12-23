import assert from "node:assert/strict";
import { describe, it } from "node:test";
import "../src/shared/ip.js";
import "../src/shared/ioc.js";
import "../src/shared/known.js";

const { Known } = globalThis;

const LIST = `
203.0.113.0/24   # VPN sortant
198.51.100.7
2001:db8::5 # proxy v6
intranet.exemple.fr
hxxps://outil[.]exemple[.]com/login
44D88612FEA8A8F36DE82E1278ABB02F # test EICAR
# ligne de commentaire
n'importe quoi
`;

describe("Known.parse", () => {
  it("recognizes ranges, IPs, domains (also from URLs) and hashes, with notes", () => {
    const entries = Known.parse(LIST);
    assert.deepEqual(
      entries.map((e) => [e.kind, e.value, e.note]),
      [
        ["cidr", "203.0.113.0/24", "VPN sortant"],
        ["ip", "198.51.100.7", ""],
        ["ip", "2001:db8::5", "proxy v6"],
        ["domain", "intranet.exemple.fr", ""],
        ["domain", "outil.exemple.com", ""],
        ["hash", "44d88612fea8a8f36de82e1278abb02f", "test EICAR"],
      ],
    );
  });

  it("ignores invalid ranges", () => {
    assert.deepEqual(Known.parse("300.1.1.0/24\n10.0.0.0/40"), []);
  });
});

describe("Known.match", () => {
  const entries = Known.parse(LIST);
  const note = (kind, value) => Known.match(entries, kind, value)?.note ?? null;

  it("matches IPs exactly or by range", () => {
    assert.equal(note("ip", "203.0.113.200"), "VPN sortant");
    assert.equal(note("ip", "198.51.100.7"), "");
    assert.equal(note("ip", "2001:DB8::5"), "proxy v6");
    assert.equal(note("ip", "203.0.114.1"), null);
  });

  it("matches domains and their subdomains, and URLs by host", () => {
    assert.equal(note("domain", "intranet.exemple.fr"), "");
    assert.equal(note("domain", "a.b.intranet.exemple.fr"), "");
    assert.equal(note("domain", "xintranet.exemple.fr"), null);
    assert.equal(note("url", "https://intranet.exemple.fr/page"), "");
    assert.equal(note("url", "http://203.0.113.9/x"), "VPN sortant");
  });

  it("matches hashes case-insensitively", () => {
    assert.equal(note("hash", "44d88612fea8a8f36de82e1278abb02f"), "test EICAR");
  });
});

describe("Known.add", () => {
  it("appends a line with its note, once", () => {
    const list = Known.add("10.0.0.0/8", "evil.example.com", "faux positif");
    assert.equal(list, "10.0.0.0/8\nevil.example.com  # faux positif");
    assert.equal(Known.add(list, "EVIL.example.com"), list);
    assert.equal(Known.add("", "1.2.3.4"), "1.2.3.4");
  });
});
