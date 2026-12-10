import assert from "node:assert/strict";
import test from "node:test";
import { normalizeDomainInput, runDomainAudit, type DnsLookupAdapter } from "../src/lib/dns-audit";

function createMockDns(data: {
  txt?: Record<string, string[][]>;
  mx?: Record<string, Array<{ exchange: string; priority: number }>>;
  cname?: Record<string, string[]>;
}): DnsLookupAdapter {
  return {
    async resolveTxt(host: string) {
      const val = data.txt?.[host.toLowerCase()];
      if (!val) throw new Error("ENOTFOUND");
      return val;
    },
    async resolveMx(host: string) {
      const val = data.mx?.[host.toLowerCase()];
      if (!val) throw new Error("ENOTFOUND");
      return val;
    },
    async resolveCname(host: string) {
      const val = data.cname?.[host.toLowerCase()];
      if (!val) throw new Error("ENOTFOUND");
      return val;
    },
  };
}

test("normalizeDomainInput handles email addresses, URLs, and rejects private targets", () => {
  assert.equal(normalizeDomainInput("ceo@Stripe.COM").domain, "stripe.com");
  assert.equal(normalizeDomainInput("https://www.github.com/org/repo").domain, "github.com");
  assert.ok(normalizeDomainInput("localhost").error);
  assert.ok(normalizeDomainInput("192.168.1.1").error);
  assert.ok(normalizeDomainInput("printer.local").error);
});

test("runDomainAudit grades a locked-down domain A+ and simulates REJECTED forgery", async () => {
  const fake2048Key = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A" + "A".repeat(360);
  const adapter = createMockDns({
    mx: {
      "secure.org": [{ exchange: "aspmx.l.google.com", priority: 1 }],
    },
    txt: {
      "secure.org": [["v=spf1 include:_spf.google.com -all"]],
      "_spf.google.com": [["v=spf1 ip4:198.51.100.0/24 -all"]],
      "_dmarc.secure.org": [["v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@secure.org"]],
      "google._domainkey.secure.org": [[`v=DKIM1; k=rsa; p=${fake2048Key}`]],
      "_mta-sts.secure.org": [["v=STSv1; id=2026121001"]],
      "_smtp._tls.secure.org": [["v=TLSRPTv1; rua=mailto:tls@secure.org"]],
      "default._bimi.secure.org": [["v=BIMI1; l=https://secure.org/logo.svg"]],
    },
  });

  const report = await runDomainAudit("secure.org", undefined, adapter);
  assert.equal(report.grade, "A+");
  assert.equal(report.score, 100);
  assert.equal(report.spoofability, "LOW");
  assert.equal(report.simulation.inboxVerdict, "REJECTED");
  assert.equal(report.mx.provider, "Google Workspace");
  assert.equal(report.spf.dnsLookupCount, 1);
  assert.equal(report.dkim.foundSelectors[0]?.keyBits, 2048);
});

test("runDomainAudit catches SPF +all critical flaw and missing DMARC", async () => {
  const adapter = createMockDns({
    mx: {
      "wideopen.org": [{ exchange: "mail.wideopen.org", priority: 10 }],
    },
    txt: {
      "wideopen.org": [["v=spf1 +all"]],
    },
  });

  const report = await runDomainAudit("wideopen.org", undefined, adapter);
  assert.equal(report.grade, "F");
  assert.equal(report.spoofability, "CRITICAL");
  assert.equal(report.simulation.inboxVerdict, "LIKELY DELIVERED");
  assert.ok(report.remediations.some((r) => r.protocol === "DMARC"));
  assert.ok(report.remediations.some((r) => r.id === "fix-spf-plus-all"));
});

test("runDomainAudit recursively counts nested SPF lookups and flags >10 PermError", async () => {
  const adapter = createMockDns({
    txt: {
      "bloated.org": [
        [
          "v=spf1 include:a.bloated.org include:b.bloated.org include:c.bloated.org include:d.bloated.org a mx -all",
        ],
      ],
      "a.bloated.org": [["v=spf1 include:a1.bloated.org include:a2.bloated.org ~all"]],
      "a1.bloated.org": [["v=spf1 a mx ~all"]],
      "a2.bloated.org": [["v=spf1 a ~all"]],
      "b.bloated.org": [["v=spf1 a ~all"]],
      "c.bloated.org": [["v=spf1 a ~all"]],
      "d.bloated.org": [["v=spf1 a ~all"]],
    },
  });

  const report = await runDomainAudit("bloated.org", undefined, adapter);
  assert.ok(report.spf.dnsLookupCount > 10);
  assert.equal(report.spf.exceedsLookupLimit, true);
  assert.equal(report.spf.status, "fail");
});
