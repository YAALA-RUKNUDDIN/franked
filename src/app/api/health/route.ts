import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json(
    {
      service: "franked",
      status: "ok",
      runtime: "nodejs",
      capabilities: ["spf-recursive-audit", "dmarc-audit", "dkim-selector-probe", "mx-fingerprint", "mta-sts", "tls-rpt", "bimi", "rfc5322-header-forensics"],
      timestamp: new Date().toISOString(),
    },
    {
      status: 200,
      headers: {
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      },
    }
  );
}
