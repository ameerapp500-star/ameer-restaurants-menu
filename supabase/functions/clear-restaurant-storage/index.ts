import { createClient } from "npm:@supabase/supabase-js@2";

const DEFAULT_ALLOWED_ORIGINS = [
  "https://ameer-restaurants-menu-test.pages.dev",
  "https://ameerapp500-star.github.io",
];

function readKeyMap(name: string): string | null {
  const raw = Deno.env.get(name);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && typeof parsed.default === "string") return parsed.default;
  } catch {
    // Older environments may expose a plain key instead of a JSON key map.
  }
  return raw;
}

function allowedOrigins() {
  const configured = (Deno.env.get("AMEER_DELETE_ALLOWED_ORIGINS") || "")
    .split(",").map(value => value.trim()).filter(Boolean);
  return new Set([...DEFAULT_ALLOWED_ORIGINS, ...configured]);
}

function corsHeaders(origin: string) {
  const allowed = allowedOrigins();
  return {
    ...(allowed.has(origin) ? { "Access-Control-Allow-Origin": origin } : {}),
    "Access-Control-Allow-Headers": "authorization, apikey, x-client-info, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}

function reply(body: Record<string, unknown>, status = 200, origin = "") {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(origin), "Content-Type": "application/json" },
  });
}

async function collectStorageFiles(admin: ReturnType<typeof createClient>, root: string) {
  const files: string[] = [];
  const visited = new Set<string>();

  async function walk(folder: string) {
    if (visited.has(folder)) return;
    visited.add(folder);
    let offset = 0;
    while (true) {
      const { data, error } = await admin.storage.from("menu-media").list(folder, {
        limit: 1000,
        offset,
        sortBy: { column: "name", order: "asc" },
      });
      if (error) throw new Error("storage_list_failed: " + error.message);
      const entries = data || [];
      for (const entry of entries) {
        if (!entry?.name || entry.name === "." || entry.name === "..") continue;
        const path = folder ? folder + "/" + entry.name : entry.name;
        if (entry.id) files.push(path);
        else await walk(path);
      }
      if (entries.length < 1000) break;
      offset += entries.length;
    }
  }

  await walk(root);
  return files;
}

async function removeStoragePrefixWithVerification(
  admin: ReturnType<typeof createClient>,
  root: string,
  initialFileCount: number,
) {
  let remaining: string[] = [];
  let lastError = "";
  let verified = false;

  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      remaining = await collectStorageFiles(admin, root);
    } catch (error) {
      lastError = String(error);
      break;
    }
    if (remaining.length === 0) {
      verified = true;
      break;
    }
    let batchFailed = false;
    for (let index = 0; index < remaining.length; index += 100) {
      const { error } = await admin.storage.from("menu-media").remove(remaining.slice(index, index + 100));
      if (error) {
        lastError = error.message;
        batchFailed = true;
        break;
      }
    }
    if (batchFailed && attempt === 2) break;
  }

  if (!verified) {
    try {
      remaining = await collectStorageFiles(admin, root);
      verified = remaining.length === 0;
    } catch (error) {
      lastError = String(error);
    }
  }

  return {
    verified,
    initialFileCount,
    remainingFileCount: remaining.length,
    deletedFileCount: verified ? Math.max(0, initialFileCount - remaining.length) : null,
    error: lastError,
  };
}

Deno.serve(async req => {
  const origin = req.headers.get("origin") || "";
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(origin) });
  if (req.method !== "POST") return reply({ error: "method_not_allowed" }, 405, origin);
  if (origin && !allowedOrigins().has(origin)) return reply({ error: "origin_not_allowed" }, 403, origin);

  try {
    const url = Deno.env.get("SUPABASE_URL");
    const publishableKey =
      readKeyMap("SUPABASE_PUBLISHABLE_KEYS") ||
      Deno.env.get("SUPABASE_ANON_KEY") ||
      Deno.env.get("SUPABASE_PUBLISHABLE_KEY");
    const secretKey =
      readKeyMap("SUPABASE_SECRET_KEYS") ||
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !publishableKey || !secretKey) {
      return reply({ error: "server_configuration_missing" }, 500, origin);
    }

    const authorization = req.headers.get("authorization") || "";
    const token = authorization.replace(/^Bearer\s+/i, "").trim();
    if (!token) return reply({ error: "authentication_required" }, 401, origin);

    const caller = createClient(url, publishableKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    const { data: authData, error: authError } = await caller.auth.getUser(token);
    if (authError || !authData.user?.id) return reply({ error: "invalid_session" }, 401, origin);

    const admin = createClient(url, secretKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    const { data: adminRecord, error: adminLookupError } = await admin
      .from("super_admins").select("user_id").eq("user_id", authData.user.id).maybeSingle();
    if (adminLookupError) return reply({ error: "admin_authorization_check_failed" }, 500, origin);
    if (!adminRecord || adminRecord.user_id !== authData.user.id) {
      return reply({ error: "super_admin_required" }, 403, origin);
    }

    const body = await req.json().catch(() => ({}));
    const restaurantId = String(body?.restaurant_id || "").trim();
    const confirmationName = String(body?.confirm_name || "").trim();
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(restaurantId)) {
      return reply({ error: "invalid_restaurant_id" }, 400, origin);
    }
    if (!confirmationName || confirmationName.length > 160) {
      return reply({ error: "restaurant_name_confirmation_required" }, 400, origin);
    }

    const { data: restaurant, error: restaurantError } = await admin
      .from("restaurants").select("id,name,slug").eq("id", restaurantId).maybeSingle();
    if (restaurantError) return reply({ error: "restaurant_lookup_failed" }, 500, origin);
    if (!restaurant) return reply({ error: "restaurant_not_found" }, 404, origin);
    if (restaurant.name !== confirmationName) {
      return reply({ error: "restaurant_name_confirmation_mismatch" }, 409, origin);
    }

    let storageFiles: string[];
    try {
      storageFiles = await collectStorageFiles(admin, "restaurants/" + restaurant.slug);
    } catch (error) {
      return reply({ error: "storage_precheck_failed", details: String(error) }, 500, origin);
    }

    const { data: cleared, error: clearError } = await admin.rpc(
      "clear_restaurant_data_for_super_admin",
      { p_restaurant_id: restaurantId },
    );
    if (clearError) {
      return reply({ error: "database_clear_failed", details: clearError.message }, 500, origin);
    }

    const storageCleanup = await removeStoragePrefixWithVerification(
      admin,
      "restaurants/" + restaurant.slug,
      storageFiles.length,
    );
    const warnings: string[] = [];
    if (!storageCleanup.verified) warnings.push("storage_cleanup_incomplete");

    return reply({
      success: true,
      restaurant_name: restaurant.name,
      restaurant_preserved: true,
      accounts_deleted: 0,
      accounts_preserved: true,
      cleared_counts: cleared?.cleared_counts || {},
      storage_files_deleted: storageCleanup.deletedFileCount,
      storage_files_found: storageCleanup.initialFileCount,
      storage_files_remaining: storageCleanup.remainingFileCount,
      storage_cleanup_verified: storageCleanup.verified,
      cleanup_complete: storageCleanup.verified,
      warnings,
    }, 200, origin);
  } catch (error) {
    console.error("clear-restaurant-storage unexpected failure:", error instanceof Error ? error.message : String(error));
    return reply({ error: "unexpected_clear_error" }, 500, origin);
  }
});
