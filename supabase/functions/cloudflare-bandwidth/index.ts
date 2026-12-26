import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "https://esm.sh/@supabase/supabase-js@2";

const ACCOUNT_ID = "556eed66a981509c2b05f40f5282a93f";
const API_TOKEN = Deno.env.get("CLOUDFLARE_ANALYTICS_API_TOKEN") ?? "";
const SITE_HOST = "ameer-restaurants-menu-test.pages.dev";
const SUPABASE_URL = Deno.env.get("SUPABASE_URL") ?? "";
const SUPABASE_ANON_KEY = Deno.env.get("SUPABASE_ANON_KEY") ?? "";

const corsHeaders = {
  "Access-Control-Allow-Headers": "authorization, apikey, content-type, x-client-info",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
  "Vary": "Origin",
};

function response(body: unknown, status: number, origin: string | null) {
  const headers = new Headers(corsHeaders);
  headers.set("Content-Type", "application/json");
  if (origin && /^https:\/\/(?:[a-z0-9-]+\.)?ameer-restaurants-menu-test\.pages\.dev$/i.test(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
  }
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers });
}

Deno.serve(async (req: Request) => {
  const origin = req.headers.get("Origin");
  if (req.method === "OPTIONS") return response({ ok: true }, 204, origin);
  if (req.method !== "POST") return response({ error: "Method not allowed" }, 405, origin);

  const authorization = req.headers.get("Authorization");
  if (!authorization?.startsWith("Bearer ") || !SUPABASE_URL || !SUPABASE_ANON_KEY) {
    return response({ error: "Unauthorized" }, 401, origin);
  }

  const supabase = createClient(SUPABASE_URL, SUPABASE_ANON_KEY, {
    global: { headers: { Authorization: authorization } },
    auth: { persistSession: false, autoRefreshToken: false },
  });
  const { data: userData, error: userError } = await supabase.auth.getUser(authorization.slice(7));
  if (userError || !userData.user) return response({ error: "Unauthorized" }, 401, origin);

  const { data: isAdmin, error: adminError } = await supabase.rpc("is_super_admin");
  if (adminError || isAdmin !== true) return response({ error: "Forbidden" }, 403, origin);

  if (!ACCOUNT_ID || !API_TOKEN) {
    return response({ error: "Cloudflare Analytics credentials are not configured." }, 503, origin);
  }

  const now = new Date();
  const monthStart = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), 1)).toISOString();
  const query = `SELECT sum(edgeResponseBytes) AS bytes, count() AS requests
    FROM events.httpRequests
    WHERE clientRequestHttpHost = '${SITE_HOST}'`;

  try {
    const analyticsResponse = await fetch(
      `https://api.cloudflare.com/client/v4/accounts/${ACCOUNT_ID}/analytics/sql`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${API_TOKEN}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ query, time_range: { start: monthStart, end: now.toISOString() } }),
      },
    );
    const result = await analyticsResponse.json();
    if (!analyticsResponse.ok || !Array.isArray(result?.data)) {
      console.error("Cloudflare Analytics query failed", analyticsResponse.status);
      return response({ error: "Cloudflare Analytics query failed." }, 502, origin);
    }

    const row = result.data[0] ?? {};
    const bytes = Math.max(0, Number(row.bytes) || 0);
    const requests = Math.max(0, Number(row.requests) || 0);
    return response({
      bytes,
      requests,
      period_start: monthStart,
      period_end: now.toISOString(),
      source: "Cloudflare Account Analytics",
      sampled: true,
      sampling_multiplier: Number(result.statistics?.abr_multiplier) || null,
    }, 200, origin);
  } catch (error) {
    console.error("Cloudflare Analytics request error", error);
    return response({ error: "Unable to reach Cloudflare Analytics." }, 502, origin);
  }
});
