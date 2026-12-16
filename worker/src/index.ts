export interface Env {
  ASSETS: Fetcher;
  STRIPE_SECRET_KEY?: string;
  STRIPE_WEBHOOK_SECRET?: string;
  STRIPE_PRICE_PRO_MONTHLY?: string; // $99/mo Pro
  STRIPE_PRICE_TEAM_MONTHLY?: string; // $399/mo Team
  PUBLIC_ORIGIN?: string;
}

const WORKER_ZERO_EGRESS_CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; connect-src 'none';";

const APP_CSP =
  "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' https://checkout.stripe.com;";

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);

    // Health & Zero-Upload Attestation Endpoint
    if (url.pathname === "/api/health" && request.method === "GET") {
      return Response.json({
        service: "tracesketch-edge",
        schema_version: "tracesketch.v1",
        zero_upload_policy: true,
        worker_csp: WORKER_ZERO_EGRESS_CSP,
        plans: {
          pro: { monthly_usd: 99 },
          team: { monthly_usd: 399 },
        },
        license_boundary:
          "Native BSD 3-Clause JA4 + Public-Domain Akamai H2 + Clean-Room RFC 793 TCP SYN; FoxIO JA4+ import-only.",
      });
    }

    // Stripe Checkout Session Creation ($99/mo Pro & $399/mo Team)
    if (url.pathname === "/api/checkout" && request.method === "POST") {
      return handleStripeCheckout(request, env, url.origin);
    }

    // Stripe Webhook with Web Crypto HMAC-SHA256 verification & 5-min replay protection
    if (url.pathname === "/api/webhook" && request.method === "POST") {
      return handleStripeWebhook(request, env);
    }

    // Explicitly reject any accidental artifact upload attempts (defense-in-depth)
    if (url.pathname.startsWith("/api/upload") || url.pathname.startsWith("/api/scan")) {
      return Response.json(
        {
          error:
            "TraceSketch is strictly zero-upload. Artifacts must be analyzed locally via the browser WASM Worker or native CLI (`tracesketch scan <file>`).",
        },
        { status: 405 }
      );
    }

    // Serve static web assets with strict CSP & isolation headers
    const assetResponse = await env.ASSETS.fetch(request);
    const headers = new Headers(assetResponse.headers);

    if (url.pathname.endsWith("/worker.js") || url.pathname === "/worker.js") {
      headers.set("Content-Security-Policy", WORKER_ZERO_EGRESS_CSP);
    } else {
      headers.set("Content-Security-Policy", APP_CSP);
    }

    if (url.pathname.endsWith(".wasm")) {
      headers.set("Content-Type", "application/wasm");
      headers.set("Cache-Control", "public, max-age=31536000, immutable");
    }

    headers.set("Strict-Transport-Security", "max-age=63072000; includeSubDomains; preload");
    headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()");
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "no-referrer");
    headers.set("Cross-Origin-Opener-Policy", "same-origin");
    headers.set("Cross-Origin-Embedder-Policy", "require-corp");

    return new Response(assetResponse.body, {
      status: assetResponse.status,
      statusText: assetResponse.statusText,
      headers,
    });
  },
};

async function handleStripeCheckout(
  request: Request,
  env: Env,
  origin: string
): Promise<Response> {
  let body: { plan?: string };
  try {
    body = await request.json();
  } catch {
    return Response.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const plan = (body.plan || "").toLowerCase();
  const priceId =
    plan === "pro"
      ? env.STRIPE_PRICE_PRO_MONTHLY
      : plan === "team"
        ? env.STRIPE_PRICE_TEAM_MONTHLY
        : undefined;

  if (!priceId) {
    return Response.json(
      { error: "Unknown plan or Stripe price ID not configured (expected 'pro' [$99/mo] or 'team' [$399/mo])." },
      { status: 400 }
    );
  }

  if (!env.STRIPE_SECRET_KEY) {
    return Response.json(
      { error: "STRIPE_SECRET_KEY is not configured in Cloudflare Worker secrets." },
      { status: 503 }
    );
  }

  const baseOrigin = env.PUBLIC_ORIGIN || origin;
  const form = new URLSearchParams();
  form.set("mode", "subscription");
  form.set("line_items[0][price]", priceId);
  form.set("line_items[0][quantity]", "1");
  form.set("success_url", `${baseOrigin}/?checkout=success&plan=${plan}`);
  form.set("cancel_url", `${baseOrigin}/?checkout=cancelled`);
  form.set("metadata[product]", "tracesketch");
  form.set("metadata[plan]", plan);

  const stripeRes = await fetch("https://api.stripe.com/v1/checkout/sessions", {
    method: "POST",
    headers: {
      Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      "Content-Type": "application/x-www-form-urlencoded",
    },
    body: form.toString(),
  });

  const payload: Record<string, unknown> = await stripeRes.json();
  if (!stripeRes.ok) {
    return Response.json(
      { error: "Stripe Checkout creation failed", detail: payload },
      { status: 502 }
    );
  }

  return Response.json({ id: payload.id, url: payload.url });
}

async function handleStripeWebhook(request: Request, env: Env): Promise<Response> {
  if (!env.STRIPE_WEBHOOK_SECRET) {
    return Response.json({ error: "STRIPE_WEBHOOK_SECRET not configured" }, { status: 503 });
  }
  const sigHeader = request.headers.get("stripe-signature");
  if (!sigHeader) {
    return Response.json({ error: "Missing stripe-signature header" }, { status: 400 });
  }
  const rawBody = await request.text();
  const valid = await verifyStripeSignature(rawBody, sigHeader, env.STRIPE_WEBHOOK_SECRET);
  if (!valid) {
    return Response.json({ error: "Invalid webhook signature" }, { status: 401 });
  }

  const event: { id?: string; type?: string } = JSON.parse(rawBody);
  return Response.json({ received: true, id: event.id, type: event.type });
}

async function verifyStripeSignature(
  payload: string,
  header: string,
  secret: string
): Promise<boolean> {
  const parts = Object.fromEntries(
    header.split(",").map((kv) => {
      const idx = kv.indexOf("=");
      return idx > 0 ? [kv.slice(0, idx).trim(), kv.slice(idx + 1).trim()] : ["", ""];
    })
  );
  const ts = Number(parts.t);
  const v1 = parts.v1;
  if (!ts || !v1 || Math.abs(Math.floor(Date.now() / 1000) - ts) > 300) {
    return false;
  }

  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sigBuf = await crypto.subtle.sign("HMAC", key, enc.encode(`${ts}.${payload}`));
  const expected = [...new Uint8Array(sigBuf)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");

  if (expected.length !== v1.length) return false;
  let diff = 0;
  for (let i = 0; i < expected.length; i++) {
    diff |= expected.charCodeAt(i) ^ v1.charCodeAt(i);
  }
  return diff === 0;
}
