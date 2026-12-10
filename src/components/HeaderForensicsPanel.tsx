"use client";

import { useState, type FormEvent } from "react";
import type { HeaderForensicReport, Severity } from "@/lib/types";
import { SAMPLE_AUTHENTIC_HEADERS, SAMPLE_BEC_SPOOF_HEADERS } from "@/lib/sample-headers";

function badgeClass(status: Severity): string {
  if (status === "pass") return "badge badge-pass";
  if (status === "warn") return "badge badge-warn";
  if (status === "fail") return "badge badge-fail";
  return "badge badge-info";
}

function formatDelay(seconds: number | null): string {
  if (seconds === null) return "Origin hop";
  if (seconds < 0) return `${seconds}s (clock skew)`;
  if (seconds < 60) return `+${seconds}s`;
  const mins = Math.floor(seconds / 60);
  const rem = seconds % 60;
  return `+${mins}m ${rem}s`;
}

interface HeaderForensicsPanelProps {
  onAuditSenderDomain: (domain: string) => void;
}

export function HeaderForensicsPanel({ onAuditSenderDomain }: HeaderForensicsPanelProps) {
  const [rawHeaders, setRawHeaders] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<HeaderForensicReport | null>(null);

  async function inspectHeaders(input: string) {
    if (!input.trim()) {
      setError("Paste raw email headers (e.g. from Gmail 'Show Original' or Outlook 'View message source').");
      return;
    }

    setLoading(true);
    setError(null);
    try {
      const response = await fetch("/api/headers", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ rawHeaders: input }),
      });
      const data = await response.json();
      if (!response.ok) {
        setError(data?.error ?? "Could not parse headers.");
        setReport(null);
      } else {
        setReport(data as HeaderForensicReport);
      }
    } catch {
      setError("Network error while reaching the header forensics API.");
      setReport(null);
    } finally {
      setLoading(false);
    }
  }

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void inspectHeaders(rawHeaders);
  }

  return (
    <section aria-label="Raw Email Header Forensic Inspector">
      <div className="hero-grid" style={{ paddingBottom: "1.75rem", marginBottom: "2rem" }}>
        <div>
          <div className="eyebrow">
            <span className="eyebrow-bar" aria-hidden="true" />
            RFC 5322 Message Source Forensics
          </div>
          <h1 className="hero-title" style={{ maxWidth: "16ch" }}>
            Trace who <span className="hero-title-accent">actually</span> sent it.
          </h1>
          <p className="hero-lead">
            Got a suspicious invoice, bank alert, or recruiter email? Copy the raw headers
            (&ldquo;Show Original&rdquo; in Gmail or &ldquo;View Source&rdquo; in Outlook) to
            uncover Reply-To hijacking, display-name impersonation, failed DKIM/DMARC checks, and
            every mail relay hop.
          </p>
        </div>

        <div className="slip-card">
          <div className="slip-header">
            <span className="slip-label">Quick Sample Dossiers</span>
            <span className="slip-serial">FORM 02-HDR</span>
          </div>
          <p style={{ fontSize: "0.9rem", color: "var(--ink-muted)", marginBottom: "0.9rem" }}>
            Test the parser immediately with a realistic Business Email Compromise (BEC) invoice
            spoof or a cleanly authenticated Stripe receipt.
          </p>
          <div style={{ display: "flex", flexWrap: "wrap", gap: "0.6rem" }}>
            <button
              type="button"
              className="btn-primary"
              disabled={loading}
              onClick={() => {
                setRawHeaders(SAMPLE_BEC_SPOOF_HEADERS);
                void inspectHeaders(SAMPLE_BEC_SPOOF_HEADERS);
              }}
            >
              LOAD BEC SPOOF SAMPLE
            </button>
            <button
              type="button"
              className="btn-secondary"
              disabled={loading}
              onClick={() => {
                setRawHeaders(SAMPLE_AUTHENTIC_HEADERS);
                void inspectHeaders(SAMPLE_AUTHENTIC_HEADERS);
              }}
            >
              LOAD VERIFIED RECEIPT
            </button>
          </div>
        </div>
      </div>

      <div className="forensics-grid">
        {/* Left: Raw Header Input */}
        <form className="slip-card forensics-sticky" onSubmit={handleSubmit}>
          <div className="slip-header">
            <span className="slip-label">Raw Email Headers</span>
            <button
              type="button"
              className="link-btn"
              onClick={() => {
                setRawHeaders("");
                setReport(null);
                setError(null);
              }}
            >
              Clear
            </button>
          </div>

          <label className="field-label" htmlFor="raw-headers-input">
            Paste full message headers (body is automatically ignored)
          </label>
          <textarea
            id="raw-headers-input"
            className="textarea-input"
            value={rawHeaders}
            onChange={(e) => setRawHeaders(e.target.value)}
            placeholder={"Received: from ...\nAuthentication-Results: ...\nFrom: ...\nReply-To: ..."}
            spellCheck={false}
          />

          <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginTop: "0.9rem", gap: "0.75rem", flexWrap: "wrap" }}>
            <span style={{ fontFamily: "var(--font-mono-stack)", fontSize: "0.72rem", color: "var(--ink-muted)" }}>
              Processed in memory only · never logged or stored
            </span>
            <button type="submit" className="btn-primary" disabled={loading}>
              {loading ? "INSPECTING..." : "INSPECT HEADERS →"}
            </button>
          </div>

          {error && (
            <div className="error-banner" role="alert">
              {error}
            </div>
          )}
        </form>

        {/* Right: Forensic Output */}
        <div>
          {!report && !loading && (
            <div className="ledger-card">
              <div className="ledger-head">
                <div>
                  <div className="ledger-num">AWAITING EVIDENCE</div>
                  <h2 className="ledger-title">What FRANKED inspects</h2>
                </div>
              </div>
              <div className="findings-list">
                <div className="finding-row">
                  <span className="badge badge-fail">BEC TRAP</span>
                  <div>
                    <div className="finding-title">Reply-To &amp; Display-Name Spoofing</div>
                    <p className="finding-detail">
                      Flags when the visible name hides another email address or when hitting Reply
                      silently routes your message to an attacker&apos;s domain.
                    </p>
                  </div>
                </div>
                <div className="finding-row">
                  <span className="badge badge-warn">ALIGNMENT</span>
                  <div>
                    <div className="finding-title">SPF, DKIM &amp; DMARC Verification</div>
                    <p className="finding-detail">
                      Extracts Authentication-Results and checks whether the DKIM signing domain
                      (d=) matches the visible From domain.
                    </p>
                  </div>
                </div>
                <div className="finding-row">
                  <span className="badge badge-pass">HOPS</span>
                  <div>
                    <div className="finding-title">Chronological Relay Chain &amp; TLS</div>
                    <p className="finding-detail">
                      Reverses prepended Received headers into origin-to-inbox order, highlighting
                      IP addresses, unencrypted SMTP hops, and relay delays.
                    </p>
                  </div>
                </div>
              </div>
            </div>
          )}

          {report && (
            <div className="dossier" style={{ marginTop: 0 }}>
              {/* Verdict Stamp */}
              <div
                className="verdict-banner"
                style={{ gridTemplateColumns: "auto minmax(0, 1fr)", padding: "1.35rem" }}
              >
                <div
                  className={
                    report.verdict === "VERIFIED"
                      ? "grade-stamp is-pass"
                      : report.verdict === "CAUTION"
                      ? "grade-stamp is-warn"
                      : "grade-stamp is-fail"
                  }
                  style={{ width: "5.7rem", height: "5.7rem" }}
                >
                  <span className="grade-letter" style={{ fontSize: "1.85rem" }}>
                    {report.riskScore}
                  </span>
                  <span className="grade-score">RISK / 100</span>
                </div>

                <div>
                  <div className="verdict-meta">
                    <span
                      className={
                        report.verdict === "VERIFIED"
                          ? "badge badge-pass"
                          : report.verdict === "CAUTION"
                          ? "badge badge-warn"
                          : "badge badge-fail"
                      }
                    >
                      VERDICT: {report.verdict}
                    </span>
                    <span className="badge badge-info">{report.headerCount} headers parsed</span>
                    {report.totalTransitSeconds !== null && (
                      <span className="badge badge-info">
                        Transit: {report.totalTransitSeconds}s
                      </span>
                    )}
                  </div>
                  <h2 className="verdict-headline" style={{ fontSize: "1.45rem" }}>
                    {report.headline}
                  </h2>
                  <p className="verdict-summary" style={{ fontSize: "0.92rem" }}>
                    {report.summary}
                  </p>
                  {report.from.domain && (
                    <div style={{ marginTop: "0.85rem" }}>
                      <button
                        type="button"
                        className="btn-secondary"
                        onClick={() => onAuditSenderDomain(report.from.domain!)}
                      >
                        AUDIT &ldquo;{report.from.domain}&rdquo; LIVE DNS →
                      </button>
                    </div>
                  )}
                </div>
              </div>

              {/* Identity Matrix */}
              <article className="ledger-card">
                <div className="ledger-head">
                  <div>
                    <div className="ledger-num">01 · SENDER IDENTITY</div>
                    <h3 className="ledger-title">Header Alignment Check</h3>
                  </div>
                </div>
                <table className="data-table">
                  <thead>
                    <tr>
                      <th>Header</th>
                      <th>Parsed Value</th>
                      <th>Domain</th>
                    </tr>
                  </thead>
                  <tbody>
                    <tr>
                      <td>From</td>
                      <td style={{ wordBreak: "break-word" }}>{report.from.raw ?? "—"}</td>
                      <td>
                        <strong>{report.from.domain ?? "—"}</strong>
                      </td>
                    </tr>
                    <tr>
                      <td>Reply-To</td>
                      <td style={{ wordBreak: "break-word" }}>{report.replyTo.raw ?? "Not set"}</td>
                      <td>
                        <strong>{report.replyTo.domain ?? "—"}</strong>
                      </td>
                    </tr>
                    <tr>
                      <td>Return-Path</td>
                      <td style={{ wordBreak: "break-word" }}>{report.returnPath.raw ?? "Not set"}</td>
                      <td>
                        <strong>{report.returnPath.domain ?? "—"}</strong>
                      </td>
                    </tr>
                    <tr>
                      <td>Subject</td>
                      <td colSpan={2} style={{ wordBreak: "break-word" }}>
                        {report.subject ?? "—"}
                      </td>
                    </tr>
                  </tbody>
                </table>
              </article>

              {/* Auth Results */}
              {report.authChecks.length > 0 && (
                <article className="ledger-card">
                  <div className="ledger-head">
                    <div>
                      <div className="ledger-num">02 · RECEIVER VERIFICATION</div>
                      <h3 className="ledger-title">Authentication Results</h3>
                    </div>
                  </div>
                  <div className="kv-grid">
                    {report.authChecks.map((check) => (
                      <div key={check.mechanism} className="kv-item">
                        <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
                          <span className="kv-label">{check.mechanism}</span>
                          <span className={badgeClass(check.status)}>
                            {check.result.toUpperCase()}
                          </span>
                        </div>
                        <div className="kv-val" style={{ fontSize: "0.75rem", fontWeight: 400, marginTop: "0.35rem" }}>
                          {check.detail}
                        </div>
                      </div>
                    ))}
                  </div>
                </article>
              )}

              {/* Findings */}
              <article className="ledger-card">
                <div className="ledger-head">
                  <div>
                    <div className="ledger-num">03 · FORENSIC SIGNALS</div>
                    <h3 className="ledger-title">Detected Anomalies &amp; Proofs</h3>
                  </div>
                </div>
                <div className="findings-list">
                  {report.findings.map((f) => (
                    <div
                      key={f.id}
                      className={`finding-row ${
                        f.severity === "fail" ? "is-fail" : f.severity === "warn" ? "is-warn" : ""
                      }`}
                    >
                      <span className={badgeClass(f.severity)}>{f.protocol}</span>
                      <div>
                        <div className="finding-title">{f.title}</div>
                        <p className="finding-detail">{f.detail}</p>
                      </div>
                    </div>
                  ))}
                </div>
              </article>

              {/* Chronological Relay Hops */}
              {report.hops.length > 0 && (
                <article className="ledger-card">
                  <div className="ledger-head">
                    <div>
                      <div className="ledger-num">04 · RELAY CHAIN (ORIGIN → INBOX)</div>
                      <h3 className="ledger-title">Server Transit Timeline</h3>
                    </div>
                    <span className="ledger-score">{report.hops.length} hops</span>
                  </div>
                  <div className="hop-list">
                    {report.hops.map((hop) => (
                      <div key={hop.index} className="hop-card">
                        <div className="hop-top">
                          <span className="hop-index">HOP 0{hop.index}</span>
                          <div style={{ display: "flex", gap: "0.4rem", flexWrap: "wrap" }}>
                            <span className={hop.encrypted ? "badge badge-pass" : "badge badge-warn"}>
                              {hop.encrypted ? "TLS ENCRYPTED" : hop.protocol ?? "UNENCRYPTED / LOCAL"}
                            </span>
                            <span className="badge badge-info">{formatDelay(hop.delaySeconds)}</span>
                          </div>
                        </div>
                        <div className="hop-route">
                          <strong>{hop.from ?? "internal handoff"}</strong> → <strong>{hop.by ?? "receiver"}</strong>
                        </div>
                        <div className="hop-meta">
                          {hop.ip && <span>IP: {hop.ip}</span>}
                          {hop.timestampRaw && <span>{hop.timestampRaw}</span>}
                        </div>
                      </div>
                    ))}
                  </div>
                </article>
              )}
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
