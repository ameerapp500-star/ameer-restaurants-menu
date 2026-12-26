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
    if (parsed && typeof parsed === "object" && typeof parsed.default === "string") {
      return parsed.default;
    }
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

  // Re-list and retry remaining objects; do not assume a successful batch
  // means the entire restaurant prefix has been removed.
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
      const batch = remaining.slice(index, index + 100);
      const { error } = await admin.storage.from("menu-media").remove(batch);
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
    // Never report objects as deleted when the final storage listing failed.
    deletedFileCount: verified ? Math.max(0, initialFileCount - remaining.length) : null,
    error: lastError
  };
}

Deno.serve(async req => {
  const origin = req.headers.get("origin") || "";
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(origin) });
  if (req.method !== "POST") return reply({ error: "method_not_allowed" }, 405, origin);
  if (origin && !allowedOrigins().has(origin)) return reply({ error: "origin_not_allowed" }, 403, origin);

  try {
    const url = Deno.env.get("SUPABASE_URL");
    // Supabase's current runtime exposes new API keys as JSON maps. Keep
    // legacy fallbacks so existing projects can migrate without downtime.
    const publishableKey =
      readKeyMap("SUPABASE_PUBLISHABLE_KEYS") ||
      Deno.env.get("SUPABASE_ANON_KEY") ||
      Deno.env.get("SUPABASE_PUBLISHABLE_KEY");
    const secretKey =
      readKeyMap("SUPABASE_SECRET_KEYS") ||
      Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !publishableKey || !secretKey) {
      console.error("delete-restaurant configuration missing:", {
        url: Boolean(url),
        publishableKey: Boolean(publishableKey),
        secretKey: Boolean(secretKey),
      });
      return reply({ error: "server_configuration_missing" }, 500, origin);
    }

    const authorization = req.headers.get("authorization") || "";
    const token = authorization.replace(/^Bearer\s+/i, "").trim();
    if (!token) return reply({ error: "authentication_required" }, 401, origin);

    // Verify the caller's JWT with Supabase Auth before checking privileges.
    const caller = createClient(url, publishableKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    const { data: authData, error: authError } = await caller.auth.getUser(token);
    if (authError || !authData.user?.id) return reply({ error: "invalid_session" }, 401, origin);

    // Authorization is decided only from the verified Auth user ID and the
    // private super_admins allow-list. The service key never leaves this server.
    // Secret API keys are API keys, not JWTs: pass them as the client
    // key and let supabase-js send them in the apikey header. Never place a
    // sb_secret_* value in Authorization.
    const admin = createClient(url, secretKey, {
      auth: { autoRefreshToken: false, persistSession: false },
    });
    const { data: adminRecord, error: adminLookupError } = await admin
      .from("super_admins")
      .select("user_id")
      .eq("user_id", authData.user.id)
      .maybeSingle();
    if (adminLookupError) {
      console.error("delete-restaurant admin lookup failed:", adminLookupError.message);
      return reply({ error: "admin_authorization_check_failed" }, 500, origin);
    }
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

    const { data: deletion, error: deletionError } = await admin.rpc(
      "delete_restaurant_for_super_admin",
      { p_restaurant_id: restaurantId },
    );
    if (deletionError) {
      return reply({ error: "database_delete_failed", details: deletionError.message }, 500, origin);
    }

    const warnings: string[] = [];
    const storageCleanup = await removeStoragePrefixWithVerification(
      admin,
      "restaurants/" + restaurant.slug,
      storageFiles.length,
    );
    if (!storageCleanup.verified) {
      warnings.push(
        "storage_cleanup_incomplete" +
        (storageCleanup.error ? ": " + storageCleanup.error : ""),
      );
    }

    const candidateIds = Array.isArray(deletion?.candidate_user_ids)
      ? deletion.candidate_user_ids.map((id: unknown) => String(id)).filter(Boolean)
      : [];
    let accountsDeleted = 0;
    const accountFailures: string[] = [];
    for (const userId of candidateIds) {
      const { error } = await admin.auth.admin.deleteUser(userId);
      if (error) accountFailures.push(userId);
      else accountsDeleted += 1;
    }
    if (accountFailures.length) {
      warnings.push("some_auth_accounts_could_not_be_deleted");
    }

    return reply({
      success: true,
      restaurant_name: restaurant.name,
      accounts_deleted: accountsDeleted,
      accounts_preserved: Number(deletion?.preserved_account_count || 0),
      accounts_failed: accountFailures.length,
      storage_files_deleted: storageCleanup.deletedFileCount,
      storage_files_found: storageCleanup.initialFileCount,
      storage_files_remaining: storageCleanup.remainingFileCount,
      storage_cleanup_verified: storageCleanup.verified,
      cleanup_complete: storageCleanup.verified && accountFailures.length === 0,
      warnings,
    }, 200, origin);
  } catch (error) {
    console.error("delete-restaurant unexpected failure:", error instanceof Error ? error.message : String(error));
    return reply({ error: "unexpected_delete_error" }, 500, origin);
  }
});
