import assert from "node:assert/strict";
import test from "node:test";
import { analyzeEmailHeaders } from "../src/lib/header-forensics";
import { SAMPLE_AUTHENTIC_HEADERS, SAMPLE_BEC_SPOOF_HEADERS } from "../src/lib/sample-headers";

test("analyzeEmailHeaders flags BEC invoice spoof with Reply-To hijack and failed auth", () => {
  const report = analyzeEmailHeaders(SAMPLE_BEC_SPOOF_HEADERS);
  assert.equal(report.verdict, "SUSPICIOUS");
  assert.ok(report.riskScore >= 70);
  assert.equal(report.from.domain, "northstar-billing-portal.biz");
  assert.equal(report.replyTo.domain, "fast-settlement-desk.org");
  assert.ok(report.findings.some((f) => f.id === "hdr-display-impersonation"));
  assert.ok(report.findings.some((f) => f.id === "hdr-reply-to-mismatch"));
  assert.ok(report.findings.some((f) => f.id === "hdr-dmarc-fail"));
  assert.equal(report.hops.length, 3);
  assert.ok(report.hops[1]?.delaySeconds && report.hops[1].delaySeconds > 300);
});

test("analyzeEmailHeaders marks cleanly authenticated TLS email VERIFIED", () => {
  const report = analyzeEmailHeaders(SAMPLE_AUTHENTIC_HEADERS);
  assert.equal(report.verdict, "VERIFIED");
  assert.equal(report.riskScore, 0);
  assert.equal(report.from.domain, "stripe.com");
  assert.equal(report.dkimSignatures[0]?.alignedWithFrom, true);
  assert.equal(report.hops.length, 3);
  assert.equal(report.hops[0]?.encrypted, true);
});
