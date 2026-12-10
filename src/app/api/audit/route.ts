import { NextResponse } from "next/server";
import { normalizeDomainInput, runDomainAudit } from "@/lib/dns-audit";

export async function POST(request: Request) {
  const started = Date.now();
  try {
    const contentLength = request.headers.get("content-length");
    if (contentLength && Number(contentLength) > 16_384) {
      return NextResponse.json(
        { error: "Request body too large." },
        { status: 413, headers: { "Cache-Control": "no-store" } }
      );
    }

    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return NextResponse.json(
        { error: "Invalid JSON payload. Send { domain: string, customSelectors?: string[] }." },
        { status: 400, headers: { "Cache-Control": "no-store" } }
      );
    }

    const payload = body as { domain?: unknown; customSelectors?: unknown };
    if (typeof payload?.domain !== "string") {
      return NextResponse.json(
        { error: "Missing 'domain' field." },
        { status: 400, headers: { "Cache-Control": "no-store" } }
      );
    }

    const validation = normalizeDomainInput(payload.domain);
    if (validation.error) {
      return NextResponse.json(
        { error: validation.error },
        { status: 400, headers: { "Cache-Control": "no-store" } }
      );
    }

    const customSelectors = Array.isArray(payload.customSelectors)
      ? payload.customSelectors.filter((s): s is string => typeof s === "string")
      : undefined;

    const report = await runDomainAudit(payload.domain, customSelectors);
    console.info(
      JSON.stringify({
        event: "domain_audit",
        domain: report.domain,
        grade: report.grade,
        score: report.score,
        durationMs: Date.now() - started,
      })
    );

    return NextResponse.json(report, {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unexpected DNS audit error.";
    console.error(JSON.stringify({ event: "domain_audit_error", message, durationMs: Date.now() - started }));
    return NextResponse.json(
      { error: message },
      { status: 500, headers: { "Cache-Control": "no-store" } }
    );
  }
}

export async function GET(request: Request) {
  const { searchParams } = new URL(request.url);
  const domain = searchParams.get("domain");
  const selectorsParam = searchParams.get("selectors");

  if (!domain) {
    return NextResponse.json(
      {
        error: "Provide a ?domain=example.com query parameter or POST JSON { domain }.",
      },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  const validation = normalizeDomainInput(domain);
  if (validation.error) {
    return NextResponse.json(
      { error: validation.error },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }

  try {
    const customSelectors = selectorsParam
      ? selectorsParam.split(",").map((s) => s.trim()).filter(Boolean)
      : undefined;

    const report = await runDomainAudit(domain, customSelectors);
    return NextResponse.json(report, {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Unexpected DNS audit error.";
    console.error(JSON.stringify({ event: "domain_audit_get_error", message }));
    return NextResponse.json(
      { error: message },
      { status: 500, headers: { "Cache-Control": "no-store" } }
    );
  }
}
