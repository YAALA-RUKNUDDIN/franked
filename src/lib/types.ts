export type Severity = "pass" | "warn" | "fail" | "info";

export type Grade = "A+" | "A" | "B" | "C" | "D" | "F";

export interface Finding {
  id: string;
  protocol: "SPF" | "DMARC" | "DKIM" | "MX" | "TRANSPORT" | "HEADERS";
  severity: Severity;
  title: string;
  detail: string;
}

export interface SpfMechanism {
  raw: string;
  qualifier: "+" | "-" | "~" | "?";
  type: string;
  value: string;
  countsTowardLookupLimit: boolean;
}

export interface SpfIncludeNode {
  domain: string;
  record: string | null;
  lookups: number;
  children: SpfIncludeNode[];
  error?: string;
}

export interface SpfAudit {
  present: boolean;
  records: string[];
  raw: string | null;
  duplicateRecords: boolean;
  allQualifier: "+" | "-" | "~" | "?" | null;
  mechanisms: SpfMechanism[];
  dnsLookupCount: number;
  lookupLimit: number;
  exceedsLookupLimit: boolean;
  hasDeprecatedPtr: boolean;
  includeTree: SpfIncludeNode[];
  score: number;
  maxScore: number;
  status: Severity;
  summary: string;
}

export interface DmarcAudit {
  present: boolean;
  recordHost: string;
  raw: string | null;
  policy: "reject" | "quarantine" | "none" | "invalid" | null;
  subdomainPolicy: "reject" | "quarantine" | "none" | "invalid" | null;
  pct: number;
  adkim: "s" | "r";
  aspf: "s" | "r";
  rua: string[];
  ruf: string[];
  fo: string | null;
  tags: Record<string, string>;
  score: number;
  maxScore: number;
  status: Severity;
  summary: string;
}

export interface DkimSelectorResult {
  selector: string;
  host: string;
  found: boolean;
  cnameTarget: string | null;
  raw: string | null;
  keyType: string | null;
  keyBits: number | null;
  revoked: boolean;
  custom: boolean;
}

export interface DkimAudit {
  probedCount: number;
  foundSelectors: DkimSelectorResult[];
  score: number;
  maxScore: number;
  status: Severity;
  summary: string;
}

export interface MxRecordItem {
  exchange: string;
  priority: number;
}

export interface MxAudit {
  present: boolean;
  isNullMx: boolean;
  records: MxRecordItem[];
  provider: string;
  score: number;
  maxScore: number;
  status: Severity;
  summary: string;
}

export interface TransportAudit {
  mtaSts: {
    present: boolean;
    raw: string | null;
    id: string | null;
  };
  tlsRpt: {
    present: boolean;
    raw: string | null;
    rua: string[];
  };
  bimi: {
    present: boolean;
    raw: string | null;
    logoUrl: string | null;
    authorityUrl: string | null;
  };
  score: number;
  maxScore: number;
  status: Severity;
  summary: string;
}

export interface RemediationRecord {
  id: string;
  priority: "critical" | "recommended" | "hardening";
  protocol: "DMARC" | "SPF" | "DKIM" | "MTA-STS" | "TLS-RPT";
  title: string;
  host: string;
  recordType: "TXT";
  value: string;
  explanation: string;
}

export interface ForgerySimulation {
  attackerAddress: string;
  spfOutcome: string;
  dkimOutcome: string;
  dmarcOutcome: string;
  inboxVerdict: "REJECTED" | "SPAM / QUARANTINE" | "LIKELY DELIVERED";
  explanation: string;
}

export interface DomainAuditReport {
  domain: string;
  normalizedFrom: string;
  auditedAt: string;
  durationMs: number;
  score: number;
  grade: Grade;
  spoofability: "LOW" | "MODERATE" | "HIGH" | "CRITICAL";
  headline: string;
  verdictSummary: string;
  mx: MxAudit;
  spf: SpfAudit;
  dmarc: DmarcAudit;
  dkim: DkimAudit;
  transport: TransportAudit;
  simulation: ForgerySimulation;
  findings: Finding[];
  remediations: RemediationRecord[];
}

export interface HeaderIdentity {
  raw: string | null;
  displayName: string | null;
  address: string | null;
  domain: string | null;
}

export interface HeaderHop {
  index: number;
  from: string | null;
  by: string | null;
  ip: string | null;
  protocol: string | null;
  encrypted: boolean;
  timestampRaw: string | null;
  timestampIso: string | null;
  delaySeconds: number | null;
  raw: string;
}

export interface HeaderAuthCheck {
  mechanism: "SPF" | "DKIM" | "DMARC" | "ARC";
  result: string;
  status: Severity;
  detail: string;
}

export interface HeaderForensicReport {
  analyzedAt: string;
  verdict: "VERIFIED" | "CAUTION" | "SUSPICIOUS";
  riskScore: number;
  headline: string;
  summary: string;
  subject: string | null;
  date: string | null;
  messageId: string | null;
  from: HeaderIdentity;
  replyTo: HeaderIdentity;
  returnPath: HeaderIdentity;
  to: string | null;
  dkimSignatures: Array<{
    domain: string | null;
    selector: string | null;
    algorithm: string | null;
    alignedWithFrom: boolean;
  }>;
  authChecks: HeaderAuthCheck[];
  hops: HeaderHop[];
  totalTransitSeconds: number | null;
  findings: Finding[];
  headerCount: number;
}
