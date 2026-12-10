import { promises as dns } from "node:dns";
import type {
  DkimAudit,
  DkimSelectorResult,
  DmarcAudit,
  DomainAuditReport,
  Finding,
  ForgerySimulation,
  Grade,
  MxAudit,
  MxRecordItem,
  RemediationRecord,
  Severity,
  SpfAudit,
  SpfIncludeNode,
  SpfMechanism,
  TransportAudit,
} from "./types";

const DEFAULT_DKIM_SELECTORS = [
  "google",
  "selector1",
  "selector2",
  "default",
  "k1",
  "s1",
  "s2",
  "dkim",
  "mail",
  "resend",
  "pm",
  "mandrill",
  "smtp",
  "protonmail",
] as const;

const DNS_TIMEOUT_MS = 4500;
const SPF_MAX_LOOKUPS = 10;
const SPF_MAX_DEPTH = 4;

const PRIVATE_OR_RESERVED_LABELS = new Set([
  "localhost",
  "local",
  "internal",
  "lan",
  "home",
  "arpa",
  "invalid",
  "test",
  "example",
]);

export interface DnsLookupAdapter {
  resolveTxt: (hostname: string) => Promise<string[][]>;
  resolveMx: (hostname: string) => Promise<Array<{ exchange: string; priority: number }>>;
  resolveCname: (hostname: string) => Promise<string[]>;
}

function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  return Promise.race([
    promise,
    new Promise<never>((_, reject) => {
      timer = setTimeout(() => reject(new Error("DNS_TIMEOUT")), ms);
    }),
  ]).finally(() => {
    if (timer) clearTimeout(timer);
  });
}

interface DohAnswer {
  name: string;
  type: number;
  TTL: number;
  data: string;
}

interface DohResponse {
  Status: number;
  Answer?: DohAnswer[];
}

function unquoteTxtData(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed.startsWith("\"")) return trimmed;
  // Parse RFC 1035 multi-chunk quoted TXT strings: "\"part1\" \"part2\""
  const chunks: string[] = [];
  let i = 0;
  while (i < trimmed.length) {
    while (i < trimmed.length && trimmed[i] !== "\"") i++;
    if (i >= trimmed.length) break;
    i++; // skip opening quote
    let chunk = "";
    while (i < trimmed.length) {
      if (trimmed[i] === "\\" && i + 1 < trimmed.length) {
        chunk += trimmed[i + 1];
        i += 2;
      } else if (trimmed[i] === "\"") {
        i++;
        break;
      } else {
        chunk += trimmed[i];
        i++;
      }
    }
    chunks.push(chunk);
  }
  return chunks.length > 0 ? chunks.join("") : trimmed;
}

async function queryDoh(hostname: string, rrType: "TXT" | "MX" | "CNAME"): Promise<DohResponse> {
  const endpoints = [
    `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${rrType}`,
    `https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=${rrType}`,
  ];

  let lastError: unknown;
  for (const url of endpoints) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), DNS_TIMEOUT_MS);
    try {
      const res = await fetch(url, {
        headers: { Accept: "application/dns-json" },
        signal: controller.signal,
        cache: "no-store",
      });
      if (!res.ok) {
        lastError = new Error(`DoH HTTP ${res.status}`);
        continue;
      }
      return (await res.json()) as DohResponse;
    } catch (err) {
      lastError = err;
    } finally {
      clearTimeout(timer);
    }
  }
  throw lastError instanceof Error ? lastError : new Error("DOH_UNREACHABLE");
}

const defaultDnsAdapter: DnsLookupAdapter = {
  async resolveTxt(hostname) {
    try {
      const data = await queryDoh(hostname, "TXT");
      const txtAnswers = (data.Answer ?? []).filter((a) => a.type === 16);
      return txtAnswers.map((a) => [unquoteTxtData(a.data)]);
    } catch {
      return withTimeout(dns.resolveTxt(hostname), DNS_TIMEOUT_MS);
    }
  },
  async resolveMx(hostname) {
    try {
      const data = await queryDoh(hostname, "MX");
      const mxAnswers = (data.Answer ?? []).filter((a) => a.type === 15);
      const parsed: Array<{ exchange: string; priority: number }> = [];
      for (const ans of mxAnswers) {
        const parts = ans.data.trim().split(/\s+/);
        if (parts.length >= 2) {
          const priority = Number.parseInt(parts[0], 10);
          const exchange = parts[1].replace(/\.$/, "") || ".";
          if (Number.isFinite(priority)) {
            parsed.push({ priority, exchange });
          }
        }
      }
      return parsed;
    } catch {
      return withTimeout(dns.resolveMx(hostname), DNS_TIMEOUT_MS);
    }
  },
  async resolveCname(hostname) {
    try {
      const data = await queryDoh(hostname, "CNAME");
      const cnameAnswers = (data.Answer ?? []).filter((a) => a.type === 5);
      return cnameAnswers.map((a) => a.data.trim().replace(/\.$/, ""));
    } catch {
      return withTimeout(dns.resolveCname(hostname), DNS_TIMEOUT_MS);
    }
  },
};

export function normalizeDomainInput(raw: string): { domain: string; error?: string } {
  const trimmed = raw.trim().toLowerCase();
  if (!trimmed) {
    return { domain: "", error: "Enter a domain name or email address to audit." };
  }
  if (trimmed.length > 255) {
    return { domain: "", error: "Input exceeds maximum domain length (255 characters)." };
  }

  let candidate = trimmed;

  // Handle pasted email address: security@stripe.com
  if (candidate.includes("@") && !candidate.includes("://")) {
    const parts = candidate.split("@");
    candidate = parts[parts.length - 1] ?? "";
  }

  // Handle pasted URL: https://www.stripe.com/docs
  if (candidate.includes("://") || candidate.includes("/")) {
    try {
      const parsed = new URL(candidate.includes("://") ? candidate : `https://${candidate}`);
      candidate = parsed.hostname;
    } catch {
      return { domain: "", error: "Could not extract a valid hostname from that input." };
    }
  }

  candidate = candidate.replace(/^\.+|\.+$/g, "").replace(/^www\./, "");

  // Reject raw IP addresses
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(candidate) || candidate.includes(":")) {
    return { domain: "", error: "Enter a domain name (e.g. stripe.com), not an IP address." };
  }

  const labels = candidate.split(".");
  if (labels.length < 2) {
    return { domain: "", error: "Include a top-level domain, such as stripe.com or gov.uk." };
  }

  const tld = labels[labels.length - 1];
  if (!tld || tld.length < 2 || PRIVATE_OR_RESERVED_LABELS.has(tld) || labels.includes("localhost")) {
    return { domain: "", error: "Private, reserved, or local domains cannot be audited via public DNS." };
  }

  const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  for (const label of labels) {
    if (!labelPattern.test(label)) {
      return { domain: "", error: `Invalid domain label "${label}". Use letters, digits, and hyphens only.` };
    }
  }

  return { domain: candidate };
}

export function sanitizeSelectors(selectors?: string[]): string[] {
  if (!Array.isArray(selectors)) return [];
  const valid: string[] = [];
  const seen = new Set<string>();
  for (const s of selectors) {
    if (typeof s !== "string") continue;
    const clean = s.trim().toLowerCase().replace(/\._domainkey.*$/, "");
    if (!clean || clean.length > 63) continue;
    if (!/^[a-z0-9][a-z0-9._-]{0,61}[a-z0-9]?$/.test(clean)) continue;
    if (!seen.has(clean)) {
      seen.add(clean);
      valid.push(clean);
    }
    if (valid.length >= 5) break;
  }
  return valid;
}

async function safeResolveTxt(hostname: string, adapter: DnsLookupAdapter): Promise<string[]> {
  try {
    const records = await adapter.resolveTxt(hostname);
    return records.map((chunks) => chunks.join(""));
  } catch {
    return [];
  }
}

async function safeResolveCname(hostname: string, adapter: DnsLookupAdapter): Promise<string | null> {
  try {
    const cnames = await adapter.resolveCname(hostname);
    return cnames[0] ?? null;
  } catch {
    return null;
  }
}

function detectMailProvider(records: MxRecordItem[]): string {
  if (records.length === 0) return "No MX published";
  if (records.length === 1 && (records[0].exchange === "." || records[0].exchange === "")) {
    return "Null MX (non-sending domain)";
  }
  const joined = records.map((r) => r.exchange.toLowerCase()).join(" ");
  if (joined.includes("google.com") || joined.includes("googlemail.com") || joined.includes("smtp.google.com")) {
    return "Google Workspace";
  }
  if (joined.includes("protection.outlook.com") || joined.includes("mail.eo.outlook.com")) {
    return "Microsoft 365";
  }
  if (joined.includes("pphosted.com") || joined.includes("proofpoint.com")) {
    return "Proofpoint Enterprise";
  }
  if (joined.includes("mimecast.com")) {
    return "Mimecast";
  }
  if (joined.includes("protonmail.ch")) {
    return "Proton Mail";
  }
  if (joined.includes("messagingengine.com")) {
    return "Fastmail";
  }
  if (joined.includes("mx.cloudflare.net")) {
    return "Cloudflare Email Routing";
  }
  if (joined.includes("zoho.com") || joined.includes("zoho.eu") || joined.includes("zoho.in")) {
    return "Zoho Mail";
  }
  if (joined.includes("amazonaws.com") || joined.includes("amazonses.com")) {
    return "Amazon SES";
  }
  if (joined.includes("icloud.com") || joined.includes("me.com")) {
    return "Apple iCloud Mail";
  }
  if (joined.includes("improvmx.com")) {
    return "ImprovMX";
  }
  if (joined.includes("mailgun.org")) {
    return "Mailgun";
  }
  if (joined.includes("emailsrvr.com")) {
    return "Rackspace Email";
  }
  return "Custom / Self-Hosted Mail";
}

function parseSpfMechanisms(record: string): SpfMechanism[] {
  const tokens = record.trim().split(/\s+/).slice(1); // drop v=spf1
  const result: SpfMechanism[] = [];

  for (const token of tokens) {
    if (!token) continue;
    let qualifier: "+" | "-" | "~" | "?" = "+";
    let body = token;
    if (body[0] === "+" || body[0] === "-" || body[0] === "~" || body[0] === "?") {
      qualifier = body[0];
      body = body.slice(1);
    }

    const eqIdx = body.indexOf("=");
    const colonIdx = body.indexOf(":");
    const slashIdx = body.indexOf("/");

    let type = body.toLowerCase();
    let value = "";

    if (eqIdx > 0 && (colonIdx === -1 || eqIdx < colonIdx)) {
      type = body.slice(0, eqIdx).toLowerCase();
      value = body.slice(eqIdx + 1);
    } else if (colonIdx > 0) {
      type = body.slice(0, colonIdx).toLowerCase();
      value = body.slice(colonIdx + 1);
    } else if (slashIdx > 0) {
      type = body.slice(0, slashIdx).toLowerCase();
      value = body.slice(slashIdx);
    }

    const countsTowardLookupLimit =
      type === "include" ||
      type === "a" ||
      type === "mx" ||
      type === "ptr" ||
      type === "exists" ||
      type === "redirect";

    result.push({
      raw: token,
      qualifier,
      type,
      value,
      countsTowardLookupLimit,
    });
  }

  return result;
}

async function resolveSpfTree(
  domain: string,
  adapter: DnsLookupAdapter,
  visited: Set<string>,
  depth: number,
  budget: { remaining: number }
): Promise<{ node: SpfIncludeNode; totalLookups: number }> {
  const normalized = domain.toLowerCase().replace(/\.$/, "");
  if (visited.has(normalized) || depth > SPF_MAX_DEPTH || budget.remaining <= 0) {
    return {
      node: {
        domain: normalized,
        record: null,
        lookups: 0,
        children: [],
        error: visited.has(normalized) ? "Circular include detected" : "Max recursion depth reached",
      },
      totalLookups: 0,
    };
  }
  visited.add(normalized);
  budget.remaining -= 1;

  const txtRecords = await safeResolveTxt(normalized, adapter);
  const spfRecord = txtRecords.find((r) => /^v=spf1(\s|$)/i.test(r.trim())) ?? null;

  if (!spfRecord) {
    return {
      node: {
        domain: normalized,
        record: null,
        lookups: 0,
        children: [],
        error: "No SPF record found at included host",
      },
      totalLookups: 0,
    };
  }

  const mechanisms = parseSpfMechanisms(spfRecord);
  let directLookups = 0;
  const includeTargets: string[] = [];

  for (const mech of mechanisms) {
    if (mech.countsTowardLookupLimit) {
      directLookups += 1;
    }
    if ((mech.type === "include" || mech.type === "redirect") && mech.value) {
      includeTargets.push(mech.value);
    }
  }

  const children: SpfIncludeNode[] = [];
  let childLookups = 0;

  const childResults = await Promise.all(
    includeTargets.map((target) => resolveSpfTree(target, adapter, visited, depth + 1, budget))
  );

  for (const res of childResults) {
    children.push(res.node);
    childLookups += res.totalLookups;
  }

  return {
    node: {
      domain: normalized,
      record: spfRecord,
      lookups: directLookups,
      children,
    },
    totalLookups: directLookups + childLookups,
  };
}

async function auditSpf(domain: string, rootTxt: string[], adapter: DnsLookupAdapter): Promise<SpfAudit> {
  const spfRecords = rootTxt.filter((r) => /^v=spf1(\s|$)/i.test(r.trim()));
  if (spfRecords.length === 0) {
    return {
      present: false,
      records: [],
      raw: null,
      duplicateRecords: false,
      allQualifier: null,
      mechanisms: [],
      dnsLookupCount: 0,
      lookupLimit: SPF_MAX_LOOKUPS,
      exceedsLookupLimit: false,
      hasDeprecatedPtr: false,
      includeTree: [],
      score: 0,
      maxScore: 25,
      status: "fail",
      summary: "No SPF record published. Receiving servers cannot verify which IPs are authorized to send mail.",
    };
  }

  const duplicateRecords = spfRecords.length > 1;
  const primary = spfRecords[0];
  const mechanisms = parseSpfMechanisms(primary);
  const allMech = mechanisms.find((m) => m.type === "all");
  const allQualifier = allMech ? allMech.qualifier : null;
  const hasDeprecatedPtr = mechanisms.some((m) => m.type === "ptr");

  const directLookups = mechanisms.filter((m) => m.countsTowardLookupLimit).length;
  const includeTargets = mechanisms
    .filter((m) => (m.type === "include" || m.type === "redirect") && m.value)
    .map((m) => m.value);

  const visited = new Set<string>([domain]);
  const budget = { remaining: 24 };
  const resolvedChildren = await Promise.all(
    includeTargets.map((target) => resolveSpfTree(target, adapter, visited, 1, budget))
  );

  const includeTree = resolvedChildren.map((r) => r.node);
  const totalLookups = directLookups + resolvedChildren.reduce((sum, r) => sum + r.totalLookups, 0);
  const exceedsLookupLimit = totalLookups > SPF_MAX_LOOKUPS;

  let score = 0;
  let status: Severity = "pass";
  let summary = "";

  if (duplicateRecords) {
    score = 4;
    status = "fail";
    summary = `Multiple SPF records found (${spfRecords.length}). RFC 7208 treats duplicate SPF records as a PermError.`;
  } else if (allQualifier === "+") {
    score = 0;
    status = "fail";
    summary = "SPF ends with +all, explicitly authorizing every IP address on the internet to send as your domain.";
  } else if (exceedsLookupLimit) {
    score = 8;
    status = "fail";
    summary = `SPF requires ${totalLookups} DNS lookups, exceeding the RFC 7208 limit of 10 and causing PermError failures.`;
  } else if (allQualifier === "-") {
    score = 25;
    status = "pass";
    summary = `Strict SPF hardfail (-all) active within lookup budget (${totalLookups}/${SPF_MAX_LOOKUPS} DNS lookups).`;
  } else if (allQualifier === "~") {
    score = 21;
    status = "pass";
    summary = `SPF softfail (~all) active (${totalLookups}/${SPF_MAX_LOOKUPS} DNS lookups). Pairs well with enforcing DMARC.`;
  } else if (allQualifier === "?") {
    score = 10;
    status = "warn";
    summary = `SPF uses neutral (?all), offering no protection against unauthorized sending servers.`;
  } else {
    const hasRedirect = mechanisms.some((m) => m.type === "redirect");
    if (hasRedirect) {
      score = 20;
      status = "pass";
      summary = `SPF delegates policy via redirect= (${totalLookups}/${SPF_MAX_LOOKUPS} DNS lookups).`;
    } else {
      score = 12;
      status = "warn";
      summary = "SPF record lacks an explicit all mechanism (-all or ~all) to define how unauthorized senders are handled.";
    }
  }

  if (hasDeprecatedPtr && score > 3) {
    score -= 3;
    if (status === "pass") status = "warn";
  }

  return {
    present: true,
    records: spfRecords,
    raw: primary,
    duplicateRecords,
    allQualifier,
    mechanisms,
    dnsLookupCount: totalLookups,
    lookupLimit: SPF_MAX_LOOKUPS,
    exceedsLookupLimit,
    hasDeprecatedPtr,
    includeTree,
    score,
    maxScore: 25,
    status,
    summary,
  };
}

function parseTagValueRecord(raw: string): Record<string, string> {
  const tags: Record<string, string> = {};
  const parts = raw.split(";");
  for (const part of parts) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    const eq = trimmed.indexOf("=");
    if (eq === -1) continue;
    const key = trimmed.slice(0, eq).trim().toLowerCase();
    const val = trimmed.slice(eq + 1).trim();
    if (key) tags[key] = val;
  }
  return tags;
}

async function auditDmarc(domain: string, adapter: DnsLookupAdapter): Promise<DmarcAudit> {
  const recordHost = `_dmarc.${domain}`;
  const txtRecords = await safeResolveTxt(recordHost, adapter);
  const raw = txtRecords.find((r) => /^v=dmarc1\b/i.test(r.trim())) ?? null;

  if (!raw) {
    return {
      present: false,
      recordHost,
      raw: null,
      policy: null,
      subdomainPolicy: null,
      pct: 100,
      adkim: "r",
      aspf: "r",
      rua: [],
      ruf: [],
      fo: null,
      tags: {},
      score: 0,
      maxScore: 40,
      status: "fail",
      summary: "No DMARC record at _dmarc. Receivers have no instructions to block forged emails claiming your domain.",
    };
  }

  const tags = parseTagValueRecord(raw);
  const parsePolicy = (v?: string): "reject" | "quarantine" | "none" | "invalid" | null => {
    if (!v) return null;
    const low = v.toLowerCase();
    if (low === "reject" || low === "quarantine" || low === "none") return low;
    return "invalid";
  };

  const policy = parsePolicy(tags.p);
  const subdomainPolicy = parsePolicy(tags.sp);
  const pctRaw = tags.pct ? Number.parseInt(tags.pct, 10) : 100;
  const pct = Number.isFinite(pctRaw) ? Math.min(100, Math.max(0, pctRaw)) : 100;
  const adkim = tags.adkim?.toLowerCase() === "s" ? "s" : "r";
  const aspf = tags.aspf?.toLowerCase() === "s" ? "s" : "r";
  const rua = tags.rua ? tags.rua.split(",").map((s) => s.trim()).filter(Boolean) : [];
  const ruf = tags.ruf ? tags.ruf.split(",").map((s) => s.trim()).filter(Boolean) : [];
  const fo = tags.fo ?? null;

  let score = 0;
  let status: Severity = "pass";
  let summary = "";

  if (policy === "reject") {
    score = pct === 100 ? 36 : Math.round(24 + (pct / 100) * 12);
    if (rua.length > 0) score += 2;
    if (subdomainPolicy === "reject" || subdomainPolicy === null) score += 2;
    status = pct < 100 ? "warn" : "pass";
    summary =
      pct === 100
        ? "DMARC enforces p=reject on 100% of traffic. Unauthenticated spoofs are dropped before reaching inboxes."
        : `DMARC sets p=reject, but pct=${pct} only enforces it on ${pct}% of mail.`;
  } else if (policy === "quarantine") {
    score = pct === 100 ? 28 : Math.round(18 + (pct / 100) * 10);
    if (rua.length > 0) score += 2;
    status = pct < 100 ? "warn" : "pass";
    summary =
      pct === 100
        ? "DMARC enforces p=quarantine. Forged emails are routed to spam/junk folders rather than outright rejected."
        : `DMARC sets p=quarantine at pct=${pct}%. Raise pct to 100 and move to p=reject for full spoofing protection.`;
  } else if (policy === "none") {
    score = rua.length > 0 ? 10 : 6;
    status = "warn";
    summary = "DMARC is in monitoring-only mode (p=none). Receivers still deliver spoofed mail straight to inboxes.";
  } else {
    score = 0;
    status = "fail";
    summary = "DMARC record is malformed or missing a valid p= policy tag.";
  }

  score = Math.min(40, score);

  return {
    present: true,
    recordHost,
    raw,
    policy,
    subdomainPolicy,
    pct,
    adkim,
    aspf,
    rua,
    ruf,
    fo,
    tags,
    score,
    maxScore: 40,
    status,
    summary,
  };
}

function estimateDkimKeyBits(base64Key: string | undefined, keyType: string): number | null {
  if (!base64Key) return null;
  if (keyType.toLowerCase() === "ed25519") return 256;
  const cleaned = base64Key.replace(/\s+/g, "");
  if (!cleaned) return null;
  try {
    const byteLen = Buffer.from(cleaned, "base64").length;
    // DER-encoded SubjectPublicKeyInfo RSA key size approximation
    if (byteLen >= 500) return 4096;
    if (byteLen >= 250) return 2048;
    if (byteLen >= 120) return 1024;
    if (byteLen >= 60) return 512;
    return byteLen * 8;
  } catch {
    return null;
  }
}

async function auditDkim(
  domain: string,
  customSelectors: string[],
  adapter: DnsLookupAdapter
): Promise<DkimAudit> {
  const customSet = new Set(customSelectors);
  const allSelectors = [...customSelectors, ...DEFAULT_DKIM_SELECTORS.filter((s) => !customSet.has(s))];

  const probes = await Promise.all(
    allSelectors.map(async (selector): Promise<DkimSelectorResult> => {
      const host = `${selector}._domainkey.${domain}`;
      const [cnameTarget, txtRecords] = await Promise.all([
        safeResolveCname(host, adapter),
        safeResolveTxt(host, adapter),
      ]);

      const raw =
        txtRecords.find((r) => /\bv=dkim1\b/i.test(r) || /\bp=/i.test(r)) ?? null;

      if (!raw && !cnameTarget) {
        return {
          selector,
          host,
          found: false,
          cnameTarget: null,
          raw: null,
          keyType: null,
          keyBits: null,
          revoked: false,
          custom: customSet.has(selector),
        };
      }

      const tags = raw ? parseTagValueRecord(raw) : {};
      const keyType = tags.k ?? (raw ? "rsa" : null);
      const hasPTag = raw ? Object.prototype.hasOwnProperty.call(tags, "p") : false;
      const revoked = hasPTag && tags.p.trim() === "";
      const keyBits = hasPTag && !revoked ? estimateDkimKeyBits(tags.p, keyType ?? "rsa") : null;

      return {
        selector,
        host,
        found: true,
        cnameTarget,
        raw,
        keyType,
        keyBits,
        revoked,
        custom: customSet.has(selector),
      };
    })
  );

  const foundSelectors = probes.filter((p) => p.found);
  const activeSelectors = foundSelectors.filter((p) => !p.revoked);
  const hasWeakKey = activeSelectors.some((p) => p.keyBits !== null && p.keyBits < 2048 && p.keyType !== "ed25519");

  let score = 0;
  let status: Severity = "info";
  let summary = "";

  if (activeSelectors.length > 0) {
    score = hasWeakKey ? 12 : 15;
    status = hasWeakKey ? "warn" : "pass";
    const names = activeSelectors.map((s) => s.selector).join(", ");
    summary = hasWeakKey
      ? `Active DKIM selector(s) found (${names}), but at least one key is below 2048-bit RSA strength.`
      : `Active cryptographic DKIM signing discovered on selector(s): ${names}.`;
  } else if (foundSelectors.length > 0) {
    score = 6;
    status = "info";
    summary = "Only revoked DKIM selector(s) found (empty p= tag). Domain may use custom selector names.";
  } else {
    // DKIM selectors are not enumerable by DNS standard, so absence across common selectors is informational, not guaranteed missing.
    score = 7;
    status = "info";
    summary = `No keys on ${allSelectors.length} common selectors. Providers often use custom selector names—supply yours to verify.`;
  }

  return {
    probedCount: allSelectors.length,
    foundSelectors,
    score,
    maxScore: 15,
    status,
    summary,
  };
}

async function auditMx(domain: string, adapter: DnsLookupAdapter): Promise<MxAudit> {
  let records: MxRecordItem[] = [];
  try {
    const rawMx = await adapter.resolveMx(domain);
    records = rawMx
      .map((r) => ({ exchange: r.exchange.toLowerCase(), priority: r.priority }))
      .sort((a, b) => a.priority - b.priority);
  } catch {
    records = [];
  }

  const isNullMx =
    records.length === 1 &&
    records[0].priority === 0 &&
    (records[0].exchange === "." || records[0].exchange === "");

  const provider = detectMailProvider(records);

  if (isNullMx) {
    return {
      present: true,
      isNullMx: true,
      records,
      provider,
      score: 10,
      maxScore: 10,
      status: "pass",
      summary: "RFC 7505 Null MX (0 .) published — explicitly declares this domain does not accept inbound email.",
    };
  }

  if (records.length === 0) {
    return {
      present: false,
      isNullMx: false,
      records: [],
      provider,
      score: 5,
      maxScore: 10,
      status: "info",
      summary: "No MX records published. Even non-mailing domains still need SPF (-all) and DMARC (p=reject) to block spoofing.",
    };
  }

  return {
    present: true,
    isNullMx: false,
    records,
    provider,
    score: 10,
    maxScore: 10,
    status: "pass",
    summary: `${records.length} MX host${records.length === 1 ? "" : "s"} active, routed through ${provider}.`,
  };
}

async function auditTransport(domain: string, adapter: DnsLookupAdapter): Promise<TransportAudit> {
  const [mtaStsTxt, tlsRptTxt, bimiTxt] = await Promise.all([
    safeResolveTxt(`_mta-sts.${domain}`, adapter),
    safeResolveTxt(`_smtp._tls.${domain}`, adapter),
    safeResolveTxt(`default._bimi.${domain}`, adapter),
  ]);

  const mtaRaw = mtaStsTxt.find((r) => /^v=stsv1\b/i.test(r.trim())) ?? null;
  const mtaTags = mtaRaw ? parseTagValueRecord(mtaRaw) : {};

  const tlsRaw = tlsRptTxt.find((r) => /^v=tlsrptv1\b/i.test(r.trim())) ?? null;
  const tlsTags = tlsRaw ? parseTagValueRecord(tlsRaw) : {};
  const tlsRua = tlsTags.rua ? tlsTags.rua.split(",").map((s) => s.trim()).filter(Boolean) : [];

  const bimiRaw = bimiTxt.find((r) => /^v=bimi1\b/i.test(r.trim())) ?? null;
  const bimiTags = bimiRaw ? parseTagValueRecord(bimiRaw) : {};

  let score = 0;
  if (mtaRaw) score += 4;
  if (tlsRaw) score += 3;
  if (bimiRaw) score += 3;

  const presentCount = [mtaRaw, tlsRaw, bimiRaw].filter(Boolean).length;
  const status: Severity = presentCount >= 2 ? "pass" : presentCount === 1 ? "info" : "info";
  const summary =
    presentCount === 3
      ? "Full modern transport & brand stack configured: MTA-STS, TLS-RPT, and BIMI."
      : presentCount > 0
      ? `${presentCount} of 3 hardening extensions active (${[mtaRaw ? "MTA-STS" : null, tlsRaw ? "TLS-RPT" : null, bimiRaw ? "BIMI" : null].filter(Boolean).join(", ")}).`
      : "Optional hardening extensions (MTA-STS, TLS-RPT, BIMI) are not published.";

  return {
    mtaSts: {
      present: Boolean(mtaRaw),
      raw: mtaRaw,
      id: mtaTags.id ?? null,
    },
    tlsRpt: {
      present: Boolean(tlsRaw),
      raw: tlsRaw,
      rua: tlsRua,
    },
    bimi: {
      present: Boolean(bimiRaw),
      raw: bimiRaw,
      logoUrl: bimiTags.l || null,
      authorityUrl: bimiTags.a || null,
    },
    score,
    maxScore: 10,
    status,
    summary,
  };
}

function buildSimulation(domain: string, spf: SpfAudit, dmarc: DmarcAudit): ForgerySimulation {
  const attackerAddress = `ceo@${domain}`;

  let spfOutcome = "FAIL (Unauthorized IP)";
  if (!spf.present) spfOutcome = "NONE (No SPF policy)";
  else if (spf.duplicateRecords || spf.exceedsLookupLimit) spfOutcome = "PERMERROR (Broken SPF)";
  else if (spf.allQualifier === "+") spfOutcome = "PASS (+all allows attacker!)";
  else if (spf.allQualifier === "?") spfOutcome = "NEUTRAL (?all ignores spoof)";
  else if (spf.allQualifier === "~") spfOutcome = "SOFTFAIL (~all marks suspicious)";
  else if (spf.allQualifier === "-") spfOutcome = "HARDFAIL (-all rejects IP)";

  const dkimOutcome = "FAIL (Attacker lacks domain private key)";

  let dmarcOutcome = "NONE — No policy published";
  let inboxVerdict: ForgerySimulation["inboxVerdict"] = "LIKELY DELIVERED";
  let explanation = "";

  if (spf.allQualifier === "+") {
    dmarcOutcome = "PASS VIA SPF — Attacker passes SPF alignment!";
    inboxVerdict = "LIKELY DELIVERED";
    explanation = `Because SPF ends in +all, an attacker sending from any server passes SPF alignment and bypasses DMARC completely.`;
  } else if (dmarc.policy === "reject" && dmarc.pct === 100) {
    dmarcOutcome = "FAIL → p=reject (Drop message)";
    inboxVerdict = "REJECTED";
    explanation = `Major inbox providers (Gmail, Outlook, Yahoo, Apple) will reject forged mail claiming ${attackerAddress} during SMTP delivery.`;
  } else if (dmarc.policy === "reject" && dmarc.pct < 100) {
    dmarcOutcome = `FAIL → p=reject (only ${dmarc.pct}% enforced)`;
    inboxVerdict = "SPAM / QUARANTINE";
    explanation = `Only ${dmarc.pct}% of spoofed attempts are rejected; the remaining ${100 - dmarc.pct}% slip past full DMARC enforcement.`;
  } else if (dmarc.policy === "quarantine") {
    dmarcOutcome = `FAIL → p=quarantine (${dmarc.pct}%)`;
    inboxVerdict = "SPAM / QUARANTINE";
    explanation = `Forged emails from ${attackerAddress} are typically diverted to the recipient's Spam/Junk folder rather than bounced.`;
  } else if (dmarc.policy === "none") {
    dmarcOutcome = "FAIL → p=none (Report only, do not block)";
    inboxVerdict = "LIKELY DELIVERED";
    explanation = `DMARC is set to monitor-only (p=none). Unless a spam filter catches the message heuristically, forged mail can reach the inbox.`;
  } else {
    dmarcOutcome = "MISSING — No DMARC policy";
    inboxVerdict = spf.allQualifier === "-" ? "SPAM / QUARANTINE" : "LIKELY DELIVERED";
    explanation =
      spf.allQualifier === "-"
        ? `SPF hardfail helps, but without DMARC, an attacker can still spoof the visible From: header while using their own Return-Path.`
        : `Without DMARC or strict SPF, an attacker can easily send spoofed messages pretending to be ${attackerAddress}.`;
  }

  return {
    attackerAddress,
    spfOutcome,
    dkimOutcome,
    dmarcOutcome,
    inboxVerdict,
    explanation,
  };
}

function buildFindingsAndRemediations(
  domain: string,
  mx: MxAudit,
  spf: SpfAudit,
  dmarc: DmarcAudit,
  dkim: DkimAudit,
  transport: TransportAudit
): { findings: Finding[]; remediations: RemediationRecord[] } {
  const findings: Finding[] = [];
  const remediations: RemediationRecord[] = [];

  // DMARC findings & fixes
  if (!dmarc.present) {
    findings.push({
      id: "dmarc-missing",
      protocol: "DMARC",
      severity: "fail",
      title: "Missing DMARC policy",
      detail: `No TXT record exists at _dmarc.${domain}. Attackers can forge the visible From: header without receiver rejection.`,
    });
    remediations.push({
      id: "fix-dmarc-add",
      priority: "critical",
      protocol: "DMARC",
      title: "Publish an enforcing DMARC record",
      host: `_dmarc.${domain}`,
      recordType: "TXT",
      value: mx.isNullMx || !mx.present
        ? `v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@${domain}`
        : `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@${domain}`,
      explanation: mx.isNullMx || !mx.present
        ? "This domain does not appear to receive mail, so you can immediately lock it down with p=reject."
        : "Start with p=quarantine while reviewing rua aggregate reports, then upgrade to p=reject.",
    });
  } else if (dmarc.policy === "none") {
    findings.push({
      id: "dmarc-none",
      protocol: "DMARC",
      severity: "warn",
      title: "DMARC is in monitor-only mode (p=none)",
      detail: "p=none logs reports but does not stop spoofed emails from reaching inboxes.",
    });
    remediations.push({
      id: "fix-dmarc-enforce",
      priority: "critical",
      protocol: "DMARC",
      title: "Upgrade DMARC from p=none to enforcement",
      host: `_dmarc.${domain}`,
      recordType: "TXT",
      value: dmarc.raw
        ? dmarc.raw.replace(/\bp=none\b/i, "p=quarantine")
        : `v=DMARC1; p=quarantine; pct=100; rua=mailto:dmarc@${domain}`,
      explanation: "Move from p=none to p=quarantine first, confirm legitimate senders pass alignment, then tighten to p=reject.",
    });
  } else if (dmarc.policy === "quarantine") {
    findings.push({
      id: "dmarc-quarantine",
      protocol: "DMARC",
      severity: "info",
      title: "DMARC quarantines spoofs instead of rejecting",
      detail: "Spoofed emails are sent to spam rather than dropped outright. Moving to p=reject closes the last gap.",
    });
    remediations.push({
      id: "fix-dmarc-reject",
      priority: "recommended",
      protocol: "DMARC",
      title: "Tighten DMARC to p=reject",
      host: `_dmarc.${domain}`,
      recordType: "TXT",
      value: dmarc.raw
        ? dmarc.raw.replace(/\bp=quarantine\b/i, "p=reject").replace(/\bpct=\d+\b/i, "pct=100")
        : `v=DMARC1; p=reject; pct=100; rua=mailto:dmarc@${domain}`,
      explanation: "Full rejection prevents spoofed mail from even sitting in a recipient's Junk folder.",
    });
  } else if (dmarc.policy === "reject") {
    findings.push({
      id: "dmarc-reject",
      protocol: "DMARC",
      severity: dmarc.pct < 100 ? "warn" : "pass",
      title: dmarc.pct < 100 ? `DMARC p=reject only enforced at ${dmarc.pct}%` : "DMARC p=reject actively blocks spoofing",
      detail:
        dmarc.pct < 100
          ? `Raise pct=${dmarc.pct} to pct=100 so every spoofed email is dropped.`
          : `Unauthenticated emails pretending to be @${domain} are instructed to be rejected.`,
    });
    if (dmarc.pct < 100 && dmarc.raw) {
      remediations.push({
        id: "fix-dmarc-pct",
        priority: "recommended",
        protocol: "DMARC",
        title: "Raise DMARC enforcement percentage to 100%",
        host: `_dmarc.${domain}`,
        recordType: "TXT",
        value: dmarc.raw.replace(/\bpct=\d+\b/i, "pct=100"),
        explanation: "Leaving pct below 100 leaves a random window for spoofed emails to bypass rejection.",
      });
    }
  }

  if (dmarc.present && dmarc.rua.length === 0) {
    findings.push({
      id: "dmarc-no-rua",
      protocol: "DMARC",
      severity: "warn",
      title: "No DMARC aggregate reporting (rua=) configured",
      detail: "Adding a rua= mailbox lets you see every server worldwide attempting to send mail as your domain.",
    });
  }

  // SPF findings & fixes
  if (!spf.present) {
    findings.push({
      id: "spf-missing",
      protocol: "SPF",
      severity: "fail",
      title: "No SPF record published",
      detail: "Publish a v=spf1 TXT record listing authorized mail servers, or 'v=spf1 -all' if the domain sends no email.",
    });
    remediations.push({
      id: "fix-spf-add",
      priority: "critical",
      protocol: "SPF",
      title: mx.isNullMx || !mx.present ? "Lock down non-sending domain with SPF -all" : "Publish an SPF record",
      host: domain,
      recordType: "TXT",
      value: mx.isNullMx || !mx.present ? "v=spf1 -all" : "v=spf1 include:_spf.google.com ~all",
      explanation:
        mx.isNullMx || !mx.present
          ? "Even parked or web-only domains should publish 'v=spf1 -all' so receivers reject all spoofed mail."
          : "Replace the include mechanism with your actual mail provider's SPF include (e.g. spf.protection.outlook.com).",
    });
  } else {
    if (spf.duplicateRecords) {
      findings.push({
        id: "spf-duplicate",
        protocol: "SPF",
        severity: "fail",
        title: `Duplicate SPF records detected (${spf.records.length})`,
        detail: "RFC 7208 forbids multiple v=spf1 TXT records on the same host. Merge them into a single TXT record.",
      });
    }
    if (spf.allQualifier === "+") {
      findings.push({
        id: "spf-plus-all",
        protocol: "SPF",
        severity: "fail",
        title: "Critical SPF flaw: +all authorizes the entire internet",
        detail: "Replace +all immediately with -all or ~all.",
      });
      remediations.push({
        id: "fix-spf-plus-all",
        priority: "critical",
        protocol: "SPF",
        title: "Replace dangerous +all with -all",
        host: domain,
        recordType: "TXT",
        value: (spf.raw ?? "v=spf1 -all").replace(/\+all\b/, "-all"),
        explanation: "+all causes every attacker IP to pass SPF checks.",
      });
    }
    if (spf.exceedsLookupLimit) {
      findings.push({
        id: "spf-lookup-limit",
        protocol: "SPF",
        severity: "fail",
        title: `SPF lookup budget exceeded (${spf.dnsLookupCount}/${spf.lookupLimit})`,
        detail: "SPF evaluations stop with PermError after 10 DNS lookups. Remove unused include: mechanisms or flatten static IP ranges.",
      });
    } else if (spf.dnsLookupCount >= 8) {
      findings.push({
        id: "spf-lookup-near",
        protocol: "SPF",
        severity: "warn",
        title: `SPF lookup budget nearly full (${spf.dnsLookupCount}/${spf.lookupLimit})`,
        detail: "Adding one more third-party SaaS mail include could push SPF over the 10-lookup RFC 7208 limit.",
      });
    } else if (!spf.duplicateRecords && (spf.allQualifier === "-" || spf.allQualifier === "~")) {
      findings.push({
        id: "spf-ok",
        protocol: "SPF",
        severity: "pass",
        title: `SPF valid with ${spf.allQualifier}all (${spf.dnsLookupCount}/${spf.lookupLimit} lookups)`,
        detail: "Authorized sender list resolves cleanly within RFC 7208 DNS lookup limits.",
      });
    }
    if (spf.hasDeprecatedPtr) {
      findings.push({
        id: "spf-ptr",
        protocol: "SPF",
        severity: "warn",
        title: "Deprecated ptr mechanism in SPF",
        detail: "RFC 7208 discourages ptr due to slow reverse DNS lookups and reliability issues.",
      });
    }
  }

  // DKIM findings
  const activeDkim = dkim.foundSelectors.filter((s) => !s.revoked);
  if (activeDkim.length > 0) {
    const weak = activeDkim.filter((s) => s.keyBits !== null && s.keyBits < 2048 && s.keyType !== "ed25519");
    if (weak.length > 0) {
      findings.push({
        id: "dkim-weak-key",
        protocol: "DKIM",
        severity: "warn",
        title: `Short DKIM RSA key detected (${weak.map((w) => `${w.selector}: ${w.keyBits}-bit`).join(", ")})`,
        detail: "Rotate to 2048-bit RSA or Ed25519 DKIM keys to resist factoring attacks.",
      });
    } else {
      findings.push({
        id: "dkim-active",
        protocol: "DKIM",
        severity: "pass",
        title: `DKIM signing verified on ${activeDkim.length} selector${activeDkim.length === 1 ? "" : "s"}`,
        detail: `Discovered active public key(s): ${activeDkim.map((s) => `${s.selector}${s.keyBits ? ` (${s.keyBits}-bit)` : ""}`).join(", ")}.`,
      });
    }
  } else {
    findings.push({
      id: "dkim-unverified",
      protocol: "DKIM",
      severity: "info",
      title: `No public keys on ${dkim.probedCount} common DKIM selectors`,
      detail: "DKIM selectors are private names chosen by your mail provider. Check an outbound email's DKIM-Signature s= tag and enter it as a custom selector.",
    });
  }

  // Transport findings & fixes
  if (!transport.mtaSts.present && mx.present && !mx.isNullMx) {
    remediations.push({
      id: "fix-mtasts",
      priority: "hardening",
      protocol: "MTA-STS",
      title: "Publish MTA-STS to enforce inbound TLS encryption",
      host: `_mta-sts.${domain}`,
      recordType: "TXT",
      value: `v=STSv1; id=${new Date().toISOString().slice(0, 10).replace(/-/g, "")}01`,
      explanation: "Prevents SMTP downgrade attacks by pairing this TXT record with https://mta-sts." + domain + "/.well-known/mta-sts.txt.",
    });
  }
  if (!transport.tlsRpt.present && mx.present && !mx.isNullMx) {
    remediations.push({
      id: "fix-tlsrpt",
      priority: "hardening",
      protocol: "TLS-RPT",
      title: "Enable SMTP TLS failure reporting (TLS-RPT)",
      host: `_smtp._tls.${domain}`,
      recordType: "TXT",
      value: `v=TLSRPTv1; rua=mailto:tls-reports@${domain}`,
      explanation: "Receives daily JSON diagnostics whenever inbound TLS negotiation fails.",
    });
  }

  return { findings, remediations };
}

function computeGrade(score: number): Grade {
  if (score >= 93) return "A+";
  if (score >= 84) return "A";
  if (score >= 72) return "B";
  if (score >= 58) return "C";
  if (score >= 40) return "D";
  return "F";
}

export async function runDomainAudit(
  rawInput: string,
  customSelectorsInput?: string[],
  adapter: DnsLookupAdapter = defaultDnsAdapter
): Promise<DomainAuditReport> {
  const started = Date.now();
  const { domain, error } = normalizeDomainInput(rawInput);
  if (error || !domain) {
    throw new Error(error ?? "Invalid domain");
  }

  const customSelectors = sanitizeSelectors(customSelectorsInput);

  const [rootTxt, mx, dmarc, dkim, transport] = await Promise.all([
    safeResolveTxt(domain, adapter),
    auditMx(domain, adapter),
    auditDmarc(domain, adapter),
    auditDkim(domain, customSelectors, adapter),
    auditTransport(domain, adapter),
  ]);

  const spf = await auditSpf(domain, rootTxt, adapter);

  // If SPF is +all, cap total score sharply regardless of other records
  let rawScore = mx.score + spf.score + dmarc.score + dkim.score + transport.score;
  if (spf.allQualifier === "+") {
    rawScore = Math.min(rawScore, 22);
  }
  const score = Math.min(100, Math.max(0, rawScore));
  const grade = computeGrade(score);

  let spoofability: DomainAuditReport["spoofability"] = "LOW";
  let headline = "";
  let verdictSummary = "";

  if (spf.allQualifier === "+" || (!dmarc.present && !spf.present)) {
    spoofability = "CRITICAL";
    headline = "Wide open to impersonation";
    verdictSummary = `Strangers can forge emails claiming to come from @${domain} with little resistance from inbox filters.`;
  } else if (!dmarc.present || dmarc.policy === "none" || spf.duplicateRecords || spf.exceedsLookupLimit) {
    spoofability = "HIGH";
    headline = "Forged mail can reach inboxes";
    verdictSummary = !dmarc.present
      ? `@${domain} lacks a DMARC record, leaving the visible From: address unprotected against spoofing.`
      : dmarc.policy === "none"
      ? `DMARC is only monitoring (p=none). Receivers still deliver unauthorized emails sent as @${domain}.`
      : `SPF configuration errors degrade sender verification for @${domain}.`;
  } else if (dmarc.policy === "quarantine" || dmarc.pct < 100) {
    spoofability = "MODERATE";
    headline = "Spoofs quarantined, not rejected";
    verdictSummary = `@${domain} routes failed spoofs to spam, but upgrading to p=reject at 100% will drop them before delivery.`;
  } else {
    spoofability = "LOW";
    headline = "Locked down against spoofing";
    verdictSummary = `@${domain} enforces DMARC p=reject with valid sender authentication. Unauthorized impersonation is dropped by receivers.`;
  }

  const simulation = buildSimulation(domain, spf, dmarc);
  const { findings, remediations } = buildFindingsAndRemediations(
    domain,
    mx,
    spf,
    dmarc,
    dkim,
    transport
  );

  return {
    domain,
    normalizedFrom: rawInput.trim(),
    auditedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
    score,
    grade,
    spoofability,
    headline,
    verdictSummary,
    mx,
    spf,
    dmarc,
    dkim,
    transport,
    simulation,
    findings,
    remediations,
  };
}
