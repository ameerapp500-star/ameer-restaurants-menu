import { createClient } from "npm:@supabase/supabase-js@2";

const ALLOWED_ORIGINS = new Set([
  "https://ameer-restaurants-menu-test.pages.dev",
  "https://ameerapp500-star.github.io",
]);
function readKey(name: string, legacyName?: string) {
  const raw = Deno.env.get(name);
  if (raw) {
    try { const parsed = JSON.parse(raw); if (parsed && typeof parsed === "object" && typeof parsed.default === "string") return parsed.default; } catch {}
    return raw;
  }
  return legacyName ? Deno.env.get(legacyName) : undefined;
}
function cors(origin: string) {
  return { ...(ALLOWED_ORIGINS.has(origin) ? { "Access-Control-Allow-Origin": origin } : {}), "Access-Control-Allow-Headers": "authorization, apikey, x-client-info, content-type", "Access-Control-Allow-Methods": "POST, OPTIONS", "Vary": "Origin" };
}
function reply(body: Record<string, unknown>, status: number, origin: string) {
  return new Response(JSON.stringify(body), { status, headers: { ...cors(origin), "Content-Type": "application/json" } });
}
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

Deno.serve(async req => {
  const origin = req.headers.get("origin") || "";
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors(origin) });
  if (req.method !== "POST") return reply({ error: "method_not_allowed" }, 405, origin);
  if (origin && !ALLOWED_ORIGINS.has(origin)) return reply({ error: "origin_not_allowed" }, 403, origin);
  try {
    const url = Deno.env.get("SUPABASE_URL");
    const publicKey = readKey("SUPABASE_PUBLISHABLE_KEYS", "SUPABASE_ANON_KEY") || readKey("SUPABASE_PUBLISHABLE_KEY");
    const secretKey = readKey("SUPABASE_SECRET_KEYS", "SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !publicKey || !secretKey) return reply({ error: "server_configuration_missing" }, 500, origin);
    const token = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "").trim();
    if (!token) return reply({ error: "authentication_required" }, 401, origin);
    const callerClient = createClient(url, publicKey, { auth: { autoRefreshToken: false, persistSession: false } });
    const { data: authData, error: authError } = await callerClient.auth.getUser(token);
    if (authError || !authData.user?.id) return reply({ error: "invalid_session" }, 401, origin);
    const callerId = authData.user.id;
    const admin = createClient(url, secretKey, { auth: { autoRefreshToken: false, persistSession: false } });
    const body = await req.json().catch(() => ({}));
    const action = String(body?.action || "");
    const { data: superAdmin, error: superError } = await admin.from("super_admins").select("user_id").eq("user_id", callerId).maybeSingle();
    if (superError) return reply({ error: "authorization_lookup_failed" }, 500, origin);
    const isSuperAdmin = superAdmin?.user_id === callerId;

    if (action === "list_accounts") {
      if (!isSuperAdmin) return reply({ error: "super_admin_required" }, 403, origin);
      const [{ data: restaurants, error: restaurantsError }, { data: staffRows, error: staffError }, { data: users, error: usersError }] = await Promise.all([
        admin.from("restaurants").select("id,name,slug,owner_id").order("name"),
        admin.from("restaurant_staff").select("id,restaurant_id,user_id,is_active"),
        admin.auth.admin.listUsers({ page: 1, perPage: 1000 }),
      ]);
      if (restaurantsError || staffError || usersError) return reply({ error: "account_list_failed", details: restaurantsError?.message || staffError?.message || usersError?.message }, 500, origin);
      const emails = new Map((users.users || []).map(user => [user.id, user.email || ""]));
      const result = (restaurants || []).map(r => ({
        id: r.id, name: r.name, slug: r.slug, owner_email: emails.get(r.owner_id) || "",
        staff: (staffRows || []).filter(s => s.restaurant_id === r.id).map(s => ({ id: s.id, email: emails.get(s.user_id) || "", is_active: !!s.is_active })),
      }));
      return reply({ success: true, restaurants: result }, 200, origin);
    }

    if (action === "reset_password") {
      const targetType = String(body?.target_type || "");
      const password = String(body?.password || "");
      if (password.length < 8 || password.length > 72) return reply({ error: "password_length_invalid" }, 400, origin);
      let targetUserId = callerId;
      if (targetType === "self") {
        if (!isSuperAdmin) return reply({ error: "super_admin_required" }, 403, origin);
      } else {
        const restaurantId = String(body?.restaurant_id || "");
        if (!uuidPattern.test(restaurantId)) return reply({ error: "invalid_restaurant_id" }, 400, origin);
        const { data: restaurant, error: restaurantError } = await admin.from("restaurants").select("id,owner_id").eq("id", restaurantId).maybeSingle();
        if (restaurantError) return reply({ error: "restaurant_lookup_failed" }, 500, origin);
        if (!restaurant) return reply({ error: "restaurant_not_found" }, 404, origin);
        const isOwner = restaurant.owner_id === callerId;
        if (!isSuperAdmin && !isOwner) return reply({ error: "not_authorized_for_restaurant" }, 403, origin);
        if (targetType === "owner") {
          if (!isSuperAdmin) return reply({ error: "super_admin_required" }, 403, origin);
          targetUserId = restaurant.owner_id;
        } else if (targetType === "staff") {
          const staffId = String(body?.staff_id || "");
          if (!uuidPattern.test(staffId)) return reply({ error: "invalid_staff_id" }, 400, origin);
          const { data: staff, error: staffError } = await admin.from("restaurant_staff").select("id,user_id").eq("id", staffId).eq("restaurant_id", restaurantId).maybeSingle();
          if (staffError) return reply({ error: "staff_lookup_failed", details: staffError.message, code: staffError.code || null }, 500, origin);
          if (!staff) return reply({ error: "staff_member_not_found_in_restaurant" }, 404, origin);
          targetUserId = staff.user_id;
        } else return reply({ error: "invalid_target_type" }, 400, origin);
      }
      const { error: updateError } = await admin.auth.admin.updateUserById(targetUserId, { password });
      if (updateError) return reply({ error: "password_reset_failed", details: updateError.message }, 500, origin);
      return reply({ success: true }, 200, origin);
    }

    const restaurantId = String(body?.restaurant_id || "");
    if (!uuidPattern.test(restaurantId)) return reply({ error: "invalid_restaurant_id" }, 400, origin);
    const { data: restaurant, error: restaurantError } = await admin.from("restaurants").select("id,owner_id").eq("id", restaurantId).maybeSingle();
    if (restaurantError) return reply({ error: "authorization_lookup_failed" }, 500, origin);
    if (!restaurant) return reply({ error: "restaurant_not_found" }, 404, origin);
    if (!isSuperAdmin && restaurant.owner_id !== callerId) return reply({ error: "not_authorized_for_restaurant" }, 403, origin);
    if (action !== "delete_staff") return reply({ error: "invalid_action" }, 400, origin);
    const staffId = String(body?.staff_id || "");
    if (!uuidPattern.test(staffId)) return reply({ error: "invalid_staff_id" }, 400, origin);
    const { data: staff, error: staffError } = await admin.from("restaurant_staff").select("id,user_id").eq("id", staffId).eq("restaurant_id", restaurantId).maybeSingle();
    if (staffError) return reply({ error: "staff_lookup_failed" }, 500, origin);
    if (!staff) return reply({ error: "staff_member_not_found_in_restaurant" }, 404, origin);
    const userId = staff.user_id;
    const cleanup = await Promise.all([
      admin.from("restaurant_staff_permissions").delete().eq("restaurant_id", restaurantId).eq("staff_id", staff.id),
      admin.from("restaurant_staff_signup_requests").delete().eq("restaurant_id", restaurantId).eq("user_id", userId),
      admin.from("restaurant_staff_invites").delete().eq("restaurant_id", restaurantId).eq("used_by", userId),
    ]);
    const cleanupError = cleanup.find(result => result.error)?.error;
    if (cleanupError) return reply({ error: "staff_related_data_cleanup_failed", details: cleanupError.message }, 500, origin);
    const { error: membershipDeleteError } = await admin.from("restaurant_staff").delete().eq("id", staff.id).eq("restaurant_id", restaurantId);
    if (membershipDeleteError) return reply({ error: "staff_membership_delete_failed", details: membershipDeleteError.message }, 500, origin);
    const [otherMemberships, ownedRestaurants, otherRequests, adminRecord] = await Promise.all([
      admin.from("restaurant_staff").select("id", { count: "exact", head: true }).eq("user_id", userId),
      admin.from("restaurants").select("id", { count: "exact", head: true }).eq("owner_id", userId),
      admin.from("restaurant_staff_signup_requests").select("id", { count: "exact", head: true }).eq("user_id", userId),
      admin.from("super_admins").select("user_id").eq("user_id", userId).maybeSingle(),
    ]);
    const checkError = otherMemberships.error || ownedRestaurants.error || otherRequests.error || adminRecord.error;
    if (checkError) return reply({ error: "account_reference_check_failed", details: checkError.message }, 500, origin);
    let accountDeleted = false;
    if (!otherMemberships.count && !ownedRestaurants.count && !otherRequests.count && !adminRecord.data) {
      const { error } = await admin.auth.admin.deleteUser(userId);
      if (error) return reply({ error: "auth_account_delete_failed", details: error.message }, 500, origin);
      accountDeleted = true;
    }
    return reply({ success: true, account_deleted: accountDeleted, account_preserved: !accountDeleted }, 200, origin);
  } catch (error) {
    console.error("staff-account-admin failure", error instanceof Error ? error.message : String(error));
    return reply({ error: "unexpected_error" }, 500, origin);
  }
});
