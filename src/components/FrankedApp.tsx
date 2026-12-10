"use client";

import { useState } from "react";
import { FrankedMark } from "./FrankedLogo";
import { DomainAuditPanel } from "./DomainAuditPanel";
import { HeaderForensicsPanel } from "./HeaderForensicsPanel";

type ActiveMode = "domain" | "headers";

export function FrankedApp() {
  const [mode, setMode] = useState<ActiveMode>("domain");
  const [handoffDomain, setHandoffDomain] = useState<string | null>(null);

  function switchMode(next: ActiveMode) {
    setMode(next);
    if (next === "headers" && typeof window !== "undefined") {
      const url = new URL(window.location.href);
      if (url.searchParams.has("domain")) {
        url.searchParams.delete("domain");
        window.history.replaceState({}, "", url.toString());
      }
    }
    if (typeof window !== "undefined") {
      window.scrollTo({ top: 0, behavior: "instant" });
    }
  }

  function handleAuditSenderDomain(domain: string) {
    setHandoffDomain(domain);
    setMode("domain");
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", minHeight: "100vh" }}>
      <header className="masthead">
        <div className="shell masthead-inner">
          <a
            href="/"
            className="brand-lockup"
            onClick={(e) => {
              e.preventDefault();
              switchMode("domain");
            }}
          >
            <FrankedMark size={34} />
            <span className="brand-wordmark">FRANKED</span>
            <span className="brand-tag">MAIL TRUST</span>
          </a>

          <nav className="mode-tabs" aria-label="Inspection modes">
            <button
              type="button"
              className={`mode-tab ${mode === "domain" ? "is-active" : ""}`}
              aria-pressed={mode === "domain"}
              onClick={() => switchMode("domain")}
            >
              01 · Domain Audit
            </button>
            <button
              type="button"
              className={`mode-tab ${mode === "headers" ? "is-active" : ""}`}
              aria-pressed={mode === "headers"}
              onClick={() => switchMode("headers")}
            >
              02 · Header Forensics
            </button>
          </nav>
        </div>
      </header>

      <main className="shell main-content" style={{ flex: 1 }}>
        {mode === "domain" ? (
          <DomainAuditPanel
            externalDomain={handoffDomain}
            onExternalDomainConsumed={() => setHandoffDomain(null)}
          />
        ) : (
          <HeaderForensicsPanel onAuditSenderDomain={handleAuditSenderDomain} />
        )}
      </main>

      <footer className="colophon">
        <div className="shell colophon-inner">
          <span>
            <strong>FRANKED</strong> — Ephemeral email authentication auditing. Zero logs, zero
            stored submissions.
          </span>
          <div className="colophon-links">
            <a href="/api/health" target="_blank" rel="noreferrer">
              API Health
            </a>
            <a
              href="https://github.com/YAALA-RUKNUDDIN/franked"
              target="_blank"
              rel="noreferrer"
            >
              GitHub Source
            </a>
            <span>RFC 7208 · 6376 · 7489 · 8461</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
