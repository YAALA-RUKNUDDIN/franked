"use client";

import { useEffect, useState, type FormEvent } from "react";
import type { DomainAuditReport, Severity, SpfIncludeNode } from "@/lib/types";

const QUICK_SAMPLES = ["stripe.com", "github.com", "cloudflare.com", "paypal.com"] as const;

function badgeClass(status: Severity): string {
  if (status === "pass") return "badge badge-pass";
  if (status === "warn") return "badge badge-warn";
  if (status === "fail") return "badge badge-fail";
  return "badge badge-info";
}

function statusLabel(status: Severity): string {
  if (status === "pass") return "PASS";
  if (status === "warn") return "CAUTION";
  if (status === "fail") return "FAIL";
  return "INFO";
}

function stampClass(grade: DomainAuditReport["grade"]): string {
  if (grade === "A+" || grade === "A") return "grade-stamp is-pass";
  if (grade === "B" || grade === "C") return "grade-stamp is-warn";
  return "grade-stamp is-fail";
}

function IncludeTreeBranch({ node }: { node: SpfIncludeNode }) {
  return (
    <li className="include-node">
      <div>
        <strong>{node.domain}</strong>{" "}
        <span style={{ color: "var(--ink-muted)" }}>
          ({node.lookups} lookup{node.lookups === 1 ? "" : "s"}
          {node.error ? ` — ${node.error}` : ""})
        </span>
      </div>
      {node.children.length > 0 && (
        <ul className="include-tree" style={{ marginTop: "0.3rem" }}>
          {node.children.map((child, idx) => (
            <IncludeTreeBranch key={`${child.domain}-${idx}`} node={child} />
          ))}
        </ul>
      )}
    </li>
  );
}

interface DomainAuditPanelProps {
  externalDomain?: string | null;
  onExternalDomainConsumed?: () => void;
}

export function DomainAuditPanel({
  externalDomain,
  onExternalDomainConsumed,
}: DomainAuditPanelProps) {
  const [domainInput, setDomainInput] = useState("");
  const [showCustomSelectors, setShowCustomSelectors] = useState(false);
  const [selectorInput, setSelectorInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<DomainAuditReport | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  async function runAudit(targetDomain: string, customSelectorsRaw = selectorInput) {
    const cleaned = targetDomain.trim();
    if (!cleaned) {
      setError("Enter a domain name or email address to audit.");
      return;
    }

    setLoading(true);
    setError(null);

    const customSelectors = customSelectorsRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      const response = await fetch("/api/audit", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          domain: cleaned,
          customSelectors: customSelectors.length > 0 ? customSelectors : undefined,
        }),
      });
      const data = await response.json();
      if (!response.ok) {
        setError(data?.error ?? "Audit failed.");
        setReport(null);
      } else {
        setReport(data as DomainAuditReport);
        const url = new URL(window.location.href);
        url.searchParams.set("domain", (data as DomainAuditReport).domain);
        window.history.replaceState({}, "", url.toString());
      }
    } catch {
      setError("Network error while reaching the DNS audit API.");
      setReport(null);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    if (externalDomain) {
      setDomainInput(externalDomain);
      void runAudit(externalDomain, "");
      onExternalDomainConsumed?.();
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalDomain]);

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const initial = params.get("domain");
    if (initial && !externalDomain) {
      setDomainInput(initial);
      void runAudit(initial, "");
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void runAudit(domainInput);
  }

  function handleCopy(id: string, text: string) {
    navigator.clipboard?.writeText(text).then(() => {
      setCopiedId(id);
      setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
    });
  }

  function exportJson() {
    if (!report) return;
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `franked-${report.domain}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  function copyPlainReport() {
    if (!report) return;
    const lines = [
      `FRANKED Email Spoofing Audit — ${report.domain}`,
      `Grade: ${report.grade} (${report.score}/100) | Spoofability: ${report.spoofability}`,
      `Verdict: ${report.headline} — ${report.verdictSummary}`,
      `Mail Provider: ${report.mx.provider}`,
      `DMARC: ${report.dmarc.raw ?? "MISSING"}`,
      `SPF (${report.spf.dnsLookupCount}/${report.spf.lookupLimit} DNS lookups): ${report.spf.raw ?? "MISSING"}`,
      `DKIM Discovered: ${report.dkim.foundSelectors.map((s) => `${s.selector}${s.keyBits ? ` (${s.keyBits}-bit)` : ""}`).join(", ") || "None on common selectors"}`,
      `Simulated Forgery (${report.simulation.attackerAddress}): ${report.simulation.inboxVerdict}`,
    ];
    handleCopy("summary", lines.join("\n"));
  }

  return (
    <section aria-label="Live Email Domain Spoofing Audit">
      {/* Asymmetric Editorial Hero */}
      <div className="hero-grid">
        <div>
          <div className="eyebrow">
            <span className="eyebrow-bar" aria-hidden="true" />
            Live DNS Postal Verification · RFC 7208 / 7489
          </div>
          <h1 className="hero-title">
            Can a stranger send email{" "}
            <span className="hero-title-accent">as you?</span>
          </h1>
          <p className="hero-lead">
            Paste any domain or email address. FRANKED runs live server-side DNS checks across
            DMARC, recursive SPF lookup chains, DKIM selectors, MX routing, MTA-STS, and BIMI — then
            tells you bluntly whether spoofed mail lands in inboxes.
          </p>
          <div className="hero-specs" aria-label="Checked protocols">
            <span className="spec-chip">DMARC p=reject / sp / pct</span>
            <span className="spec-chip">Recursive 10-Lookup SPF Counter</span>
            <span className="spec-chip">14+ DKIM Selectors &amp; Key Bits</span>
            <span className="spec-chip">MTA-STS · TLS-RPT · BIMI</span>
          </div>
        </div>

        {/* Tactile Postal Audit Slip */}
        <form className="slip-card" onSubmit={handleSubmit} noValidate>
          <div className="slip-header">
            <span className="slip-label">Inspection Dispatch Slip</span>
            <span className="slip-serial">FORM 01-DNS</span>
          </div>

          <label className="field-label" htmlFor="domain-input">
            Domain, website URL, or sender email
          </label>
          <div className="input-row">
            <input
              id="domain-input"
              className="text-input"
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="stripe.com or ceo@company.com"
              autoComplete="off"
              spellCheck={false}
            />
            <button type="submit" className="btn-primary" disabled={loading}>
              {loading ? "AUDITING..." : "RUN AUDIT →"}
            </button>
          </div>

          <div className="selector-toggle">
            <button
              type="button"
              className="link-btn"
              onClick={() => setShowCustomSelectors((v) => !v)}
            >
              {showCustomSelectors ? "− Hide custom DKIM selectors" : "+ Probe custom DKIM selectors"}
            </button>
            {showCustomSelectors && (
              <input
                className="text-input"
                type="text"
                value={selectorInput}
                onChange={(e) => setSelectorInput(e.target.value)}
                placeholder="e.g. dkim2024, mailchimp, postmark (comma-separated)"
                aria-label="Custom DKIM selectors"
                spellCheck={false}
              />
            )}
          </div>

          <div className="sample-strip">
            <span className="sample-label">Try live:</span>
            {QUICK_SAMPLES.map((sample) => (
              <button
                key={sample}
                type="button"
                className="sample-pill"
                disabled={loading}
                onClick={() => {
                  setDomainInput(sample);
                  void runAudit(sample);
                }}
              >
                {sample}
              </button>
            ))}
          </div>

          {error && (
            <div className="error-banner" role="alert">
              {error}
            </div>
          )}
        </form>
      </div>

      {/* Loading Indicator */}
      {loading && (
        <div className="loading-strip" role="status" aria-live="polite">
          <div>
            <div className="loading-title">Querying authoritative DNS records...</div>
            <div className="loading-sub">
              Resolving MX, DMARC, recursive SPF include chains, 14+ DKIM selectors, MTA-STS, and BIMI
            </div>
          </div>
          <div className="pulse-bars" aria-hidden="true">
            <span />
            <span />
            <span />
          </div>
        </div>
      )}

      {/* Idle Primer before first audit */}
      {!report && !loading && (
        <div className="primer-grid">
          <article className="primer-card">
            <div className="primer-num">01 / ENVELOPE AUTH</div>
            <h2 className="primer-title">Catches the 10-lookup SPF trap</h2>
            <p className="primer-copy">
              Adding Google Workspace, HubSpot, Zendesk, and SendGrid easily crosses RFC 7208&apos;s
              10-DNS-lookup cap, silently breaking SPF into PermError. FRANKED walks nested includes
              recursively so you see the true count.
            </p>
          </article>
          <article className="primer-card">
            <div className="primer-num">02 / FORGERY SIMULATION</div>
            <h2 className="primer-title">Plain-English spoof verdict</h2>
            <p className="primer-copy">
              No vague security jargon. Every audit simulates what happens if an attacker sends a
              forged message claiming to be <code>ceo@domain.com</code> right now and prints exact
              copy-paste DNS fixes.
            </p>
          </article>
          <article className="primer-card">
            <div className="primer-num">03 / ZERO STORAGE</div>
            <h2 className="primer-title">Ephemeral live inspection</h2>
            <p className="primer-copy">
              Audits execute live on the backend against public DNS resolvers and return immediately.
              No accounts, no trackers, and no domains stored in a database.
            </p>
          </article>
        </div>
      )}

      {/* Complete Audit Dossier */}
      {report && !loading && (
        <div className="dossier" aria-live="polite">
          {/* Verdict Stamp Banner */}
          <div className="verdict-banner">
            <div className={stampClass(report.grade)} aria-label={`Grade ${report.grade}, ${report.score} out of 100`}>
              <span className="grade-letter">{report.grade}</span>
              <span className="grade-score">{report.score}/100</span>
            </div>

            <div>
              <div className="verdict-meta">
                <span className="domain-title">{report.domain}</span>
                <span
                  className={
                    report.spoofability === "LOW"
                      ? "badge badge-pass"
                      : report.spoofability === "MODERATE"
                      ? "badge badge-warn"
                      : "badge badge-fail"
                  }
                >
                  SPOOF RISK: {report.spoofability}
                </span>
                <span className="badge badge-info">{report.mx.provider}</span>
                <span className="badge badge-info">{report.durationMs}ms live DNS</span>
              </div>
              <h2 className="verdict-headline">{report.headline}</h2>
              <p className="verdict-summary">{report.verdictSummary}</p>
            </div>

            <div className="verdict-actions">
              <button type="button" className="btn-secondary" onClick={copyPlainReport}>
                {copiedId === "summary" ? "COPIED SUMMARY ✓" : "COPY SUMMARY"}
              </button>
              <button type="button" className="btn-secondary" onClick={exportJson}>
                EXPORT JSON
              </button>
            </div>
          </div>

          {/* Attacker Simulation Strip */}
          <div className="sim-strip">
            <div className="sim-top">
              <span className="sim-kicker">
                Simulated Forgery Test · Forged &ldquo;{report.simulation.attackerAddress}&rdquo; from unauthorized IP
              </span>
              <span
                className={
                  report.simulation.inboxVerdict === "REJECTED"
                    ? "sim-verdict-pill is-rejected"
                    : report.simulation.inboxVerdict === "SPAM / QUARANTINE"
                    ? "sim-verdict-pill is-quarantine"
                    : "sim-verdict-pill is-delivered"
                }
              >
                OUTCOME: {report.simulation.inboxVerdict}
              </span>
            </div>
            <div className="sim-grid">
              <div>
                <div className="sim-cell-label">SPF Check</div>
                <div className="sim-cell-val">{report.simulation.spfOutcome}</div>
              </div>
              <div>
                <div className="sim-cell-label">DKIM Check</div>
                <div className="sim-cell-val">{report.simulation.dkimOutcome}</div>
              </div>
              <div>
                <div className="sim-cell-label">DMARC Disposition</div>
                <div className="sim-cell-val">{report.simulation.dmarcOutcome}</div>
              </div>
            </div>
            <p className="sim-note">{report.simulation.explanation}</p>
          </div>

          {/* 6-Card Architectural Protocol Ledger */}
          <div className="ledger-grid">
            {/* 01 DMARC */}
            <article className="ledger-card">
              <div className="ledger-head">
                <div>
                  <div className="ledger-num">01 · RFC 7489</div>
                  <h3 className="ledger-title">DMARC Enforcement</h3>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <span className="ledger-score">
                    {report.dmarc.score}/{report.dmarc.maxScore}
                  </span>
                  <span className={badgeClass(report.dmarc.status)}>
                    {statusLabel(report.dmarc.status)}
                  </span>
                </div>
              </div>
              <p className="ledger-summary">{report.dmarc.summary}</p>
              <div className="kv-grid">
                <div className="kv-item">
                  <div className="kv-label">Policy (p=)</div>
                  <div className="kv-val">{report.dmarc.policy ?? "MISSING"}</div>
                </div>
                <div className="kv-item">
                  <div className="kv-label">Subdomain (sp=)</div>
                  <div className="kv-val">{report.dmarc.subdomainPolicy ?? "Inherits p="}</div>
                </div>
                <div className="kv-item">
                  <div className="kv-label">Enforced Volume (pct=)</div>
                  <div className="kv-val">{report.dmarc.present ? `${report.dmarc.pct}%` : "—"}</div>
                </div>
                <div className="kv-item">
                  <div className="kv-label">Alignment (DKIM / SPF)</div>
                  <div className="kv-val">
                    {report.dmarc.present
                      ? `${report.dmarc.adkim === "s" ? "Strict" : "Relaxed"} / ${report.dmarc.aspf === "s" ? "Strict" : "Relaxed"}`
                      : "—"}
                  </div>
                </div>
              </div>
              {report.dmarc.raw ? (
                <pre className="code-well">{report.dmarc.raw}</pre>
              ) : (
                <div className="code-well">No TXT record published at {report.dmarc.recordHost}</div>
              )}
            </article>

            {/* 02 SPF + Recursive Lookup Meter */}
            <article className="ledger-card">
              <div className="ledger-head">
                <div>
                  <div className="ledger-num">02 · RFC 7208</div>
                  <h3 className="ledger-title">SPF &amp; Lookup Budget</h3>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <span className="ledger-score">
                    {report.spf.score}/{report.spf.maxScore}
                  </span>
                  <span className={badgeClass(report.spf.status)}>
                    {statusLabel(report.spf.status)}
                  </span>
                </div>
              </div>
              <p className="ledger-summary">{report.spf.summary}</p>

              {/* 10-Lookup Segmented Meter */}
              <div>
                <div className="lookup-meter-head">
                  <span>Recursive DNS Lookup Budget</span>
                  <span
                    style={{
                      color: report.spf.exceedsLookupLimit
                        ? "var(--vermilion-dark)"
                        : report.spf.dnsLookupCount >= 8
                        ? "var(--ochre)"
                        : "var(--pine)",
                    }}
                  >
                    {report.spf.dnsLookupCount} / {report.spf.lookupLimit} LOOKUPS
                  </span>
                </div>
                <div className="lookup-segments" role="img" aria-label={`${report.spf.dnsLookupCount} of 10 SPF DNS lookups used`}>
                  {Array.from({ length: 10 }).map((_, idx) => {
                    const filled = idx < report.spf.dnsLookupCount;
                    const cls = !filled
                      ? "lookup-seg"
                      : report.spf.exceedsLookupLimit
                      ? "lookup-seg filled-over"
                      : report.spf.dnsLookupCount >= 8
                      ? "lookup-seg filled-warn"
                      : "lookup-seg filled-ok";
                    return <span key={idx} className={cls} />;
                  })}
                </div>
              </div>

              {report.spf.mechanisms.length > 0 && (
                <div className="mech-list">
                  {report.spf.mechanisms.map((m, idx) => (
                    <span
                      key={`${m.raw}-${idx}`}
                      className={`mech-tag ${m.countsTowardLookupLimit ? "counts" : ""}`}
                      title={m.countsTowardLookupLimit ? "Counts toward 10-DNS-lookup limit" : "Zero DNS lookup cost"}
                    >
                      {m.raw}
                    </span>
                  ))}
                </div>
              )}

              {report.spf.includeTree.length > 0 && (
                <details>
                  <summary className="link-btn" style={{ cursor: "pointer" }}>
                    Inspect recursive include chain ({report.spf.includeTree.length} top-level)
                  </summary>
                  <ul className="include-tree" style={{ marginTop: "0.6rem" }}>
                    {report.spf.includeTree.map((node, idx) => (
                      <IncludeTreeBranch key={`${node.domain}-${idx}`} node={node} />
                    ))}
                  </ul>
                </details>
              )}

              {report.spf.raw ? (
                <pre className="code-well">{report.spf.raw}</pre>
              ) : (
                <div className="code-well">No v=spf1 TXT record published at {report.domain}</div>
              )}
            </article>

            {/* 03 DKIM Selector Discovery */}
            <article className="ledger-card">
              <div className="ledger-head">
                <div>
                  <div className="ledger-num">03 · RFC 6376</div>
                  <h3 className="ledger-title">DKIM Key Discovery</h3>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <span className="ledger-score">
                    {report.dkim.score}/{report.dkim.maxScore}
                  </span>
                  <span className={badgeClass(report.dkim.status)}>
                    {statusLabel(report.dkim.status)}
                  </span>
                </div>
              </div>
              <p className="ledger-summary">{report.dkim.summary}</p>
              {report.dkim.foundSelectors.length > 0 ? (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Selector</th>
                      <th>Key</th>
                      <th>Target / Status</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.dkim.foundSelectors.map((sel) => (
                      <tr key={sel.selector}>
                        <td>
                          <strong>{sel.selector}</strong>
                          {sel.custom ? " (custom)" : ""}
                        </td>
                        <td>
                          {sel.revoked
                            ? "REVOKED (p=)"
                            : sel.keyBits
                            ? `${(sel.keyType ?? "rsa").toUpperCase()} ${sel.keyBits}-bit`
                            : sel.keyType ?? "CNAME"}
                        </td>
                        <td style={{ wordBreak: "break-all" }}>
                          {sel.cnameTarget ? `CNAME → ${sel.cnameTarget}` : "Direct TXT public key"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="code-well">
                  Probed {report.dkim.probedCount} common selectors (google, selector1, selector2, default, k1, s1, s2, dkim, mail, resend, pm, mandrill, smtp, protonmail). None published under those names.
                </div>
              )}
            </article>

            {/* 04 MX & Mail Infrastructure */}
            <article className="ledger-card">
              <div className="ledger-head">
                <div>
                  <div className="ledger-num">04 · RFC 5321 / 7505</div>
                  <h3 className="ledger-title">MX &amp; Mail Infrastructure</h3>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <span className="ledger-score">
                    {report.mx.score}/{report.mx.maxScore}
                  </span>
                  <span className={badgeClass(report.mx.status)}>
                    {statusLabel(report.mx.status)}
                  </span>
                </div>
              </div>
              <p className="ledger-summary">{report.mx.summary}</p>
              {report.mx.records.length > 0 ? (
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Priority</th>
                      <th>Mail Exchange Host</th>
                    </tr>
                  </thead>
                  <tbody>
                    {report.mx.records.map((rec, idx) => (
                      <tr key={`${rec.exchange}-${idx}`}>
                        <td>{rec.priority}</td>
                        <td style={{ wordBreak: "break-all" }}>{rec.exchange || "."}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              ) : (
                <div className="code-well">No MX records resolved for {report.domain}.</div>
              )}
            </article>

            {/* 05 Transport & Brand Integrity */}
            <article className="ledger-card full-span">
              <div className="ledger-head">
                <div>
                  <div className="ledger-num">05 · RFC 8461 / 8460 / BIMI</div>
                  <h3 className="ledger-title">Transport Security &amp; Inbox Brand Trust</h3>
                </div>
                <div style={{ display: "flex", alignItems: "center", gap: "0.5rem" }}>
                  <span className="ledger-score">
                    {report.transport.score}/{report.transport.maxScore}
                  </span>
                  <span className={badgeClass(report.transport.status)}>
                    {statusLabel(report.transport.status)}
                  </span>
                </div>
              </div>
              <div className="primer-grid" style={{ marginTop: 0 }}>
                <div className="kv-item">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span className="kv-label">MTA-STS (_mta-sts)</span>
                    <span className={report.transport.mtaSts.present ? "badge badge-pass" : "badge badge-info"}>
                      {report.transport.mtaSts.present ? "ACTIVE" : "NOT SET"}
                    </span>
                  </div>
                  <div className="kv-val" style={{ marginTop: "0.45rem" }}>
                    {report.transport.mtaSts.raw ?? "Prevents SMTP TLS downgrade attacks."}
                  </div>
                </div>
                <div className="kv-item">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span className="kv-label">TLS-RPT (_smtp._tls)</span>
                    <span className={report.transport.tlsRpt.present ? "badge badge-pass" : "badge badge-info"}>
                      {report.transport.tlsRpt.present ? "ACTIVE" : "NOT SET"}
                    </span>
                  </div>
                  <div className="kv-val" style={{ marginTop: "0.45rem" }}>
                    {report.transport.tlsRpt.raw ?? "Reports inbound TLS negotiation failures."}
                  </div>
                </div>
                <div className="kv-item">
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                    <span className="kv-label">BIMI (default._bimi)</span>
                    <span className={report.transport.bimi.present ? "badge badge-pass" : "badge badge-info"}>
                      {report.transport.bimi.present ? "ACTIVE" : "NOT SET"}
                    </span>
                  </div>
                  <div className="kv-val" style={{ marginTop: "0.45rem" }}>
                    {report.transport.bimi.logoUrl ?? "Verified SVG brand mark in supported inboxes."}
                  </div>
                </div>
              </div>
            </article>

            {/* 06 Copy-Paste DNS Fixes */}
            {report.remediations.length > 0 && (
              <article className="ledger-card full-span">
                <div className="ledger-head">
                  <div>
                    <div className="ledger-num">06 · ACTIONABLE DNS RECORDS</div>
                    <h3 className="ledger-title">Copy-Paste DNS Remediation</h3>
                  </div>
                  <span className="badge badge-warn">
                    {report.remediations.length} SUGGESTED CHANGE{report.remediations.length === 1 ? "" : "S"}
                  </span>
                </div>
                <div className="fix-list">
                  {report.remediations.map((fix) => (
                    <div key={fix.id} className="fix-item">
                      <div className="fix-top">
                        <span className="fix-title">{fix.title}</span>
                        <span
                          className={
                            fix.priority === "critical"
                              ? "badge badge-fail"
                              : fix.priority === "recommended"
                              ? "badge badge-warn"
                              : "badge badge-info"
                          }
                        >
                          {fix.priority.toUpperCase()} · {fix.protocol}
                        </span>
                      </div>
                      <div className="fix-record-grid">
                        <span>
                          <strong>{fix.recordType}</strong>
                        </span>
                        <span style={{ wordBreak: "break-all" }}>{fix.host}</span>
                        <code style={{ wordBreak: "break-all" }}>{fix.value}</code>
                        <button
                          type="button"
                          className="btn-secondary"
                          onClick={() => handleCopy(fix.id, fix.value)}
                        >
                          {copiedId === fix.id ? "COPIED ✓" : "COPY VALUE"}
                        </button>
                      </div>
                      <p className="fix-explanation">{fix.explanation}</p>
                    </div>
                  ))}
                </div>
              </article>
            )}

            {/* Findings Ledger */}
            <article className="ledger-card full-span">
              <div className="ledger-head">
                <div>
                  <div className="ledger-num">AUDIT LOG</div>
                  <h3 className="ledger-title">Itemized Security Findings</h3>
                </div>
                <span className="ledger-score">{report.findings.length} checks</span>
              </div>
              <div className="findings-list">
                {report.findings.map((finding) => (
                  <div
                    key={finding.id}
                    className={`finding-row ${
                      finding.severity === "fail"
                        ? "is-fail"
                        : finding.severity === "warn"
                        ? "is-warn"
                        : ""
                    }`}
                  >
                    <span className={badgeClass(finding.severity)}>
                      {finding.protocol} · {statusLabel(finding.severity)}
                    </span>
                    <div>
                      <div className="finding-title">{finding.title}</div>
                      <p className="finding-detail">{finding.detail}</p>
                    </div>
                  </div>
                ))}
              </div>
            </article>
          </div>
        </div>
      )}
    </section>
  );
}
