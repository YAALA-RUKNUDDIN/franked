import type {
  Finding,
  HeaderAuthCheck,
  HeaderForensicReport,
  HeaderHop,
  HeaderIdentity,
  Severity,
} from "./types";

interface ParsedHeaderPair {
  name: string;
  lower: string;
  value: string;
}

function unfoldHeaders(raw: string): ParsedHeaderPair[] {
  const normalized = raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  // Stop at the blank line separating headers from body, if a full email was pasted
  const splitIdx = normalized.indexOf("\n\n");
  const headerBlock = splitIdx !== -1 ? normalized.slice(0, splitIdx) : normalized;

  const lines = headerBlock.split("\n");
  const pairs: ParsedHeaderPair[] = [];

  for (const line of lines) {
    if (!line.trim()) continue;
    if (/^[ \t]+/.test(line) && pairs.length > 0) {
      pairs[pairs.length - 1].value += " " + line.trim();
    } else {
      const colon = line.indexOf(":");
      if (colon > 0) {
        const name = line.slice(0, colon).trim();
        const value = line.slice(colon + 1).trim();
        if (/^[A-Za-z0-9-]+$/.test(name)) {
          pairs.push({ name, lower: name.toLowerCase(), value });
        }
      }
    }
  }
  return pairs;
}

export function extractOrganizationalDomain(domain: string | null): string | null {
  if (!domain) return null;
  const clean = domain.toLowerCase().replace(/^\.+|\.+$/g, "");
  const parts = clean.split(".");
  if (parts.length <= 2) return clean;
  // Common multi-part public suffixes
  const twoPartTlds = new Set(["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "com.br", "co.in", "co.jp", "com.sg"]);
  const lastTwo = parts.slice(-2).join(".");
  if (twoPartTlds.has(lastTwo) && parts.length >= 3) {
    return parts.slice(-3).join(".");
  }
  return lastTwo;
}

function parseIdentity(raw: string | null): HeaderIdentity {
  if (!raw) {
    return { raw: null, displayName: null, address: null, domain: null };
  }

  const trimmed = raw.trim();
  const angleMatch = trimmed.match(/<([^<>\s]+@[^<>\s]+)>/);
  let address: string | null = null;
  let displayName: string | null = null;

  if (angleMatch) {
    address = angleMatch[1].trim().toLowerCase();
    const before = trimmed.slice(0, angleMatch.index).trim().replace(/^["']+|["']+$/g, "").trim();
    displayName = before || null;
  } else {
    const plainMatch = trimmed.match(/([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    if (plainMatch) {
      address = plainMatch[1].toLowerCase();
    }
  }

  const domain = address && address.includes("@") ? address.split("@")[1].toLowerCase() : null;
  return { raw: trimmed, displayName, address, domain };
}

function parseDkimSignature(val: string, fromOrgDomain: string | null) {
  const tags: Record<string, string> = {};
  for (const part of val.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const k = part.slice(0, eq).trim().toLowerCase();
    const v = part.slice(eq + 1).trim();
    if (k) tags[k] = v;
  }
  const domain = tags.d?.toLowerCase() ?? null;
  const dkimOrg = extractOrganizationalDomain(domain);
  const alignedWithFrom = Boolean(fromOrgDomain && dkimOrg && fromOrgDomain === dkimOrg);
  return {
    domain,
    selector: tags.s ?? null,
    algorithm: tags.a ?? null,
    alignedWithFrom,
  };
}

function statusFromAuthResult(result: string): Severity {
  const low = result.toLowerCase();
  if (low === "pass" || low === "bestguesspass") return "pass";
  if (low === "fail" || low === "hardfail" || low === "permerror" || low === "policy") return "fail";
  if (low === "softfail" || low === "neutral" || low === "temperror" || low === "none") return "warn";
  return "info";
}

function parseAuthResults(pairs: ParsedHeaderPair[]): HeaderAuthCheck[] {
  const checks: HeaderAuthCheck[] = [];
  const seen = new Set<string>();

  const authHeaders = pairs.filter(
    (p) =>
      p.lower === "authentication-results" ||
      p.lower === "arc-authentication-results" ||
      p.lower === "received-spf"
  );

  for (const header of authHeaders) {
    if (header.lower === "received-spf") {
      const m = header.value.match(/^(pass|fail|softfail|neutral|none|temperror|permerror)\b/i);
      if (m && !seen.has("SPF")) {
        seen.add("SPF");
        checks.push({
          mechanism: "SPF",
          result: m[1].toLowerCase(),
          status: statusFromAuthResult(m[1]),
          detail: header.value.slice(0, 180),
        });
      }
      continue;
    }

    const mechanisms: Array<{ key: "SPF" | "DKIM" | "DMARC" | "ARC"; regex: RegExp }> = [
      { key: "SPF", regex: /\bspf=([a-z]+)/i },
      { key: "DKIM", regex: /\bdkim=([a-z]+)/i },
      { key: "DMARC", regex: /\bdmarc=([a-z]+)/i },
      { key: "ARC", regex: /\barc=([a-z]+)/i },
    ];

    for (const mech of mechanisms) {
      const match = header.value.match(mech.regex);
      if (match && !seen.has(mech.key)) {
        seen.add(mech.key);
        const result = match[1].toLowerCase();
        // Extract local clause snippet around the match
        const clauseStart = Math.max(0, (match.index ?? 0));
        const semi = header.value.indexOf(";", clauseStart);
        const snippet =
          semi !== -1
            ? header.value.slice(clauseStart, semi).trim()
            : header.value.slice(clauseStart, clauseStart + 140).trim();

        checks.push({
          mechanism: mech.key,
          result,
          status: statusFromAuthResult(result),
          detail: snippet,
        });
      }
    }
  }

  return checks;
}

function parseReceivedHops(pairs: ParsedHeaderPair[]): {
  hops: HeaderHop[];
  totalTransitSeconds: number | null;
} {
  // Received headers are prepended by each mail server, so reverse for chronological origin -> inbox order
  const received = pairs.filter((p) => p.lower === "received").reverse();
  const parsed: HeaderHop[] = [];
  let prevMs: number | null = null;
  let firstMs: number | null = null;
  let lastMs: number | null = null;

  for (let i = 0; i < received.length; i++) {
    const raw = received[i].value;
    const fromMatch = raw.match(/\bfrom\s+([^\s(;]+)/i);
    const byMatch = raw.match(/\bby\s+([^\s(;]+)/i);
    const withMatch = raw.match(/\bwith\s+([A-Za-z0-9_-]+)/i);

    const ipv4Match = raw.match(/\b((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})\b/);
    const ipv6Match = raw.match(/\[(?:IPv6:)?([0-9a-fA-F:]{6,})\]/);
    const ip = ipv4Match?.[1] ?? ipv6Match?.[1] ?? null;

    const protocol = withMatch?.[1] ?? null;
    const encrypted = Boolean(
      (protocol && /s$|tls|ssl|esmtps/i.test(protocol)) ||
        /\b(TLSv1(?:\.[0-3])?|version=TLS|cipher=)/i.test(raw)
    );

    const semiIdx = raw.lastIndexOf(";");
    const timestampRaw = semiIdx !== -1 ? raw.slice(semiIdx + 1).trim() : null;
    let timestampIso: string | null = null;
    let delaySeconds: number | null = null;

    if (timestampRaw) {
      const cleanedTs = timestampRaw.replace(/\s*\([^)]*\)\s*$/, "").trim();
      const ms = Date.parse(cleanedTs);
      if (!Number.isNaN(ms)) {
        timestampIso = new Date(ms).toISOString();
        if (firstMs === null) firstMs = ms;
        lastMs = ms;
        if (prevMs !== null) {
          delaySeconds = Math.round((ms - prevMs) / 1000);
        }
        prevMs = ms;
      }
    }

    parsed.push({
      index: i + 1,
      from: fromMatch?.[1] ?? null,
      by: byMatch?.[1] ?? null,
      ip,
      protocol,
      encrypted,
      timestampRaw,
      timestampIso,
      delaySeconds,
      raw,
    });
  }

  const totalTransitSeconds =
    firstMs !== null && lastMs !== null && lastMs >= firstMs
      ? Math.round((lastMs - firstMs) / 1000)
      : null;

  return { hops: parsed, totalTransitSeconds };
}

export function analyzeEmailHeaders(rawHeaders: string): HeaderForensicReport {
  const trimmed = rawHeaders.trim();
  if (!trimmed) {
    throw new Error("Paste raw email headers to inspect.");
  }

  const pairs = unfoldHeaders(trimmed);
  if (pairs.length === 0) {
    throw new Error("No valid RFC 5322 headers detected. Paste lines like 'From: ...', 'Received: ...', 'Authentication-Results: ...'.");
  }

  const getFirst = (lowerName: string): string | null =>
    pairs.find((p) => p.lower === lowerName)?.value ?? null;

  const from = parseIdentity(getFirst("from"));
  const replyTo = parseIdentity(getFirst("reply-to"));
  const returnPath = parseIdentity(getFirst("return-path"));
  const subject = getFirst("subject");
  const date = getFirst("date");
  const messageId = getFirst("message-id");
  const to = getFirst("to");

  const fromOrg = extractOrganizationalDomain(from.domain);
  const replyOrg = extractOrganizationalDomain(replyTo.domain);
  const returnOrg = extractOrganizationalDomain(returnPath.domain);

  const dkimSignatures = pairs
    .filter((p) => p.lower === "dkim-signature")
    .map((p) => parseDkimSignature(p.value, fromOrg));

  const authChecks = parseAuthResults(pairs);
  const { hops, totalTransitSeconds } = parseReceivedHops(pairs);

  const findings: Finding[] = [];
  let riskScore = 0;

  // 1. Check Display-Name impersonation (e.g. "support@paypal.com <scammer@gmail.com>")
  if (from.displayName && from.address) {
    const embeddedEmail = from.displayName.match(/[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    if (embeddedEmail) {
      const displayOrg = extractOrganizationalDomain(embeddedEmail[1]);
      if (displayOrg && fromOrg && displayOrg !== fromOrg) {
        riskScore += 40;
        findings.push({
          id: "hdr-display-impersonation",
          protocol: "HEADERS",
          severity: "fail",
          title: "Display-name email impersonation detected",
          detail: `The display name shows "${from.displayName}" (${displayOrg}), while the actual sending address is ${from.address} (${fromOrg}).`,
        });
      }
    }
  }

  // 2. Check Reply-To hijacking (classic BEC / fake invoice trap)
  if (replyTo.domain && from.domain && replyOrg !== fromOrg) {
    riskScore += 32;
    findings.push({
      id: "hdr-reply-to-mismatch",
      protocol: "HEADERS",
      severity: "fail",
      title: `Reply-To redirects replies to a different domain (${replyTo.domain})`,
      detail: `Email appears from ${from.address}, but hitting Reply sends responses to ${replyTo.address}. Common in invoice fraud and executive impersonation.`,
    });
  }

  // 3. Check Return-Path alignment
  if (returnPath.domain && from.domain && returnOrg !== fromOrg) {
    riskScore += 14;
    findings.push({
      id: "hdr-return-path-mismatch",
      protocol: "HEADERS",
      severity: "warn",
      title: `Return-Path envelope domain (${returnPath.domain}) differs from From (${from.domain})`,
      detail: "Envelope sender does not match the visible From domain. Legitimate bulk senders sometimes do this, so verify DKIM alignment.",
    });
  }

  // 4. Evaluate Authentication-Results
  const dmarcCheck = authChecks.find((c) => c.mechanism === "DMARC");
  const spfCheck = authChecks.find((c) => c.mechanism === "SPF");
  const dkimCheck = authChecks.find((c) => c.mechanism === "DKIM");

  if (dmarcCheck) {
    if (dmarcCheck.status === "fail") {
      riskScore += 40;
      findings.push({
        id: "hdr-dmarc-fail",
        protocol: "DMARC",
        severity: "fail",
        title: `DMARC authentication failed (${dmarcCheck.result})`,
        detail: "Receiving server confirmed this message failed DMARC alignment against the visible From domain.",
      });
    } else if (dmarcCheck.status === "pass") {
      findings.push({
        id: "hdr-dmarc-pass",
        protocol: "DMARC",
        severity: "pass",
        title: "DMARC authentication passed",
        detail: dmarcCheck.detail,
      });
    }
  }

  if (spfCheck) {
    if (spfCheck.status === "fail") {
      riskScore += 25;
      findings.push({
        id: "hdr-spf-fail",
        protocol: "SPF",
        severity: "fail",
        title: `SPF check failed (${spfCheck.result})`,
        detail: "The originating mail server IP was not authorized by the sender's SPF record.",
      });
    } else if (spfCheck.result === "softfail") {
      riskScore += 15;
      findings.push({
        id: "hdr-spf-softfail",
        protocol: "SPF",
        severity: "warn",
        title: "SPF softfail (~all)",
        detail: "Originating server was not listed in SPF; message marked suspicious.",
      });
    } else if (spfCheck.status === "pass") {
      findings.push({
        id: "hdr-spf-pass",
        protocol: "SPF",
        severity: "pass",
        title: "SPF passed",
        detail: spfCheck.detail,
      });
    }
  }

  if (dkimCheck) {
    if (dkimCheck.status === "fail") {
      riskScore += 25;
      findings.push({
        id: "hdr-dkim-fail",
        protocol: "DKIM",
        severity: "fail",
        title: `DKIM signature verification failed (${dkimCheck.result})`,
        detail: "Cryptographic signature did not verify — message may have been tampered with or forged.",
      });
    } else if (dkimCheck.status === "pass") {
      findings.push({
        id: "hdr-dkim-pass",
        protocol: "DKIM",
        severity: "pass",
        title: "DKIM cryptographic signature verified",
        detail: dkimCheck.detail,
      });
    }
  }

  // 5. DKIM Signature alignment check
  if (dkimSignatures.length > 0 && fromOrg) {
    const anyAligned = dkimSignatures.some((sig) => sig.alignedWithFrom);
    if (!anyAligned) {
      riskScore += 16;
      findings.push({
        id: "hdr-dkim-unaligned",
        protocol: "DKIM",
        severity: "warn",
        title: `DKIM signed by ${dkimSignatures[0].domain ?? "unknown"}, not ${fromOrg}`,
        detail: "A third-party domain signed this message instead of the visible From domain.",
      });
    }
  }

  // 6. Hop security & delay anomalies (ignore final internal delivery hops that have no 'from' host)
  const unencryptedExternalHops = hops.filter(
    (h) => h.from && h.protocol && !h.encrypted && /smtp/i.test(h.protocol)
  );
  if (unencryptedExternalHops.length > 0) {
    riskScore += 8;
    findings.push({
      id: "hdr-unencrypted-hop",
      protocol: "TRANSPORT",
      severity: "warn",
      title: `${unencryptedExternalHops.length} relay hop${unencryptedExternalHops.length === 1 ? "" : "s"} lacked TLS encryption`,
      detail: "Cleartext SMTP hops allow passive interception on intermediate networks.",
    });
  }

  const slowHop = hops.find((h) => h.delaySeconds !== null && h.delaySeconds > 300);
  if (slowHop) {
    findings.push({
      id: "hdr-slow-hop",
      protocol: "HEADERS",
      severity: "info",
      title: `Relay delay of ${slowHop.delaySeconds}s at hop #${slowHop.index}`,
      detail: `Transit stalled before reaching ${slowHop.by ?? "next hop"} (greylisting, queueing, or clock skew).`,
    });
  }

  if (authChecks.length === 0 && dkimSignatures.length === 0) {
    riskScore += 18;
    findings.push({
      id: "hdr-no-auth",
      protocol: "HEADERS",
      severity: "warn",
      title: "No Authentication-Results or DKIM-Signature headers found",
      detail: "Either the message lacked authentication headers or only partial headers were pasted.",
    });
  }

  riskScore = Math.min(100, riskScore);

  let verdict: HeaderForensicReport["verdict"] = "VERIFIED";
  let headline = "Authentication signals look consistent";
  let summary = "Sender identity, cryptographic signatures, and relay headers align with no high-risk spoofing markers.";

  if (riskScore >= 40) {
    verdict = "SUSPICIOUS";
    headline = "High-risk spoofing or redirection signals";
    summary = "This message contains strong indicators of impersonation, Reply-To hijacking, or failed authentication. Do not trust links or payment requests.";
  } else if (riskScore >= 15) {
    verdict = "CAUTION";
    headline = "Alignment gaps or unverified signals";
    summary = "Some headers diverge or lack full cryptographic verification. Double-check the sender through an independent channel before acting.";
  }

  return {
    analyzedAt: new Date().toISOString(),
    verdict,
    riskScore,
    headline,
    summary,
    subject,
    date,
    messageId,
    from,
    replyTo,
    returnPath,
    to,
    dkimSignatures,
    authChecks,
    hops,
    totalTransitSeconds,
    findings,
    headerCount: pairs.length,
  };
}
