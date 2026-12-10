import { NextResponse } from "next/server";
import { analyzeEmailHeaders } from "@/lib/header-forensics";

const MAX_HEADER_BYTES = 131_072; // 128 KB

export async function POST(request: Request) {
  const started = Date.now();
  try {
    const contentLength = request.headers.get("content-length");
    if (contentLength && Number(contentLength) > MAX_HEADER_BYTES) {
      return NextResponse.json(
        { error: "Header payload exceeds 128 KB limit." },
        { status: 413, headers: { "Cache-Control": "no-store" } }
      );
    }

    let body: unknown;
    try {
      body = await request.json();
    } catch {
      return NextResponse.json(
        { error: "Invalid JSON payload. Send { rawHeaders: string }." },
        { status: 400, headers: { "Cache-Control": "no-store" } }
      );
    }

    const payload = body as { rawHeaders?: unknown };
    if (typeof payload?.rawHeaders !== "string" || !payload.rawHeaders.trim()) {
      return NextResponse.json(
        { error: "Paste raw email headers into 'rawHeaders'." },
        { status: 400, headers: { "Cache-Control": "no-store" } }
      );
    }

    if (Buffer.byteLength(payload.rawHeaders, "utf8") > MAX_HEADER_BYTES) {
      return NextResponse.json(
        { error: "Header payload exceeds 128 KB limit." },
        { status: 413, headers: { "Cache-Control": "no-store" } }
      );
    }

    const report = analyzeEmailHeaders(payload.rawHeaders);
    console.info(
      JSON.stringify({
        event: "header_forensics",
        verdict: report.verdict,
        riskScore: report.riskScore,
        hops: report.hops.length,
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
    const message = err instanceof Error ? err.message : "Could not parse email headers.";
    console.error(JSON.stringify({ event: "header_forensics_error", message }));
    return NextResponse.json(
      { error: message },
      { status: 400, headers: { "Cache-Control": "no-store" } }
    );
  }
}
