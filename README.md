<p align="left">
  <img src="public/brand/franked-mark.svg" alt="FRANKED postal cancellation mark" width="64" height="64" />
</p>

# FRANKED

**Can a stranger send email pretending to be your domain?**

FRANKED is a full-stack email authentication auditor and raw RFC 5322 email header forensic tool. Paste any domain, website URL, or sender email to run live server-side DNS checks across **DMARC, recursive SPF lookup chains, DKIM selectors, MX routing, MTA-STS, TLS-RPT, and BIMI** — or paste raw email headers from a suspicious message to uncover Reply-To hijacking, display-name impersonation, alignment failures, and server relay hops.

## What It Solves

- **Live Email Spoofing Audit (`01 · Domain Audit`)**:
  - **DMARC (`_dmarc.<domain>`)**: Evaluates policy (`reject`, `quarantine`, `none`), subdomain policy (`sp=`), rollout percentage (`pct=`), strict/relaxed alignment (`adkim`, `aspf`), and reporting URIs (`rua`, `ruf`).
  - **Recursive SPF Lookup Counter (`RFC 7208`)**: Parses every mechanism (`include:`, `a`, `mx`, `ip4:`, `ip6:`, `redirect=`, `ptr`) and walks nested `include:` chains recursively to catch the silent **10-DNS-lookup PermError ceiling**.
  - **DKIM Key Discovery (`RFC 6376`)**: Probes 14 common selectors in parallel plus custom user-supplied selectors, follows CNAME targets, detects revoked (`p=`) keys, and estimates RSA/Ed25519 key strength (flagging sub-2048-bit keys).
  - **MX & Mail Infrastructure (`RFC 5321 / 7505`)**: Resolves priority-sorted MX records, fingerprints the mail provider (Google Workspace, Microsoft 365, Proton Mail, Fastmail, Proofpoint, Mimecast, Cloudflare, Zoho, Amazon SES, etc.), and detects Null MX (`0 .`).
  - **Transport & Brand Trust**: Checks **MTA-STS** (`_mta-sts`), **TLS-RPT** (`_smtp._tls`), and **BIMI** (`default._bimi`).
  - **Simulated Forgery Test & Copy-Paste DNS Fixes**: Shows what happens if an attacker sends a forged `ceo@<domain>` message right now and outputs ready-to-paste DNS `TXT` remediation records.
- **Raw Email Header Forensics (`02 · Header Forensics`)**:
  - Unfolds RFC 5322 headers (`From`, `Reply-To`, `Return-Path`, `Authentication-Results`, `DKIM-Signature`, `Received`).
  - Catches **display-name email spoofing**, **Reply-To domain hijacking** (common in Business Email Compromise / invoice fraud), **Return-Path divergence**, and unaligned DKIM signatures.
  - Reconstructs the chronological **origin → inbox relay timeline** with IP addresses, TLS/ESMTPS encryption status, and hop-to-hop transit delays.
  - One-click handoff to run a live DNS audit on the extracted `From:` domain.

## Design Direction

Instead of the usual dark-mode neon-green security dashboard, FRANKED uses a tactile **ink-and-paper postal sorting dossier** aesthetic:

- **Typography**: `Bricolage Grotesque` (800 ExtraBold display headings), `Hanken Grotesk` (editorial body), and `IBM Plex Mono` (DNS records & header telemetry), self-hosted via `next/font/google`.
- **Palette**: Warm archival paper (`#F2ECE1`), linen sheet (`#FAF6EE`), fountain-pen ink (`#161822`), postal vermilion (`#C93B22`), franking pine (`#1B5439`), and ochre brass (`#965704`).
- **Mark**: Custom hand-built geometric F-cancellation stamp SVG (`public/brand/franked-mark.svg`), constructed on a 48×48 integer grid with solid fills that hold crisp at 16px favicon scale.

## Architecture & API

Built with **Next.js 15 (App Router)**, **TypeScript**, and **Node.js Serverless Functions** (`node:dns/promises`) deployed on Vercel. Audits run ephemerally in memory — zero database, zero user tracking, and zero stored submissions.

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/api/audit` | `POST` / `GET` | Runs live DNS resolution (`{ domain, customSelectors? }` or `?domain=stripe.com`) and returns a scored `DomainAuditReport`. |
| `/api/headers` | `POST` | Parses raw RFC 5322 email headers (`{ rawHeaders }`, capped at 128 KB) and returns a `HeaderForensicReport`. |
| `/api/health` | `GET` | Returns service runtime status and supported inspection capabilities. |

## Local Development

Requires **Node.js 22+**.

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000). No environment variables or external API keys are required.

### Tests & Production Build

```bash
npm test
npm run build
```

## License

MIT
