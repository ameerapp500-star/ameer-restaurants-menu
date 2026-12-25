import { createClient } from "npm:@supabase/supabase-js@2";

const DEFAULT_ALLOWED_ORIGINS = [
  "https://ameer-restaurants-menu-test.pages.dev",
  "https://ameerapp500-star.github.io",
];
function getAllowedOrigins() {
  const configured = (Deno.env.get("STAFF_SIGNUP_ALLOWED_ORIGINS") || "")
    .split(",").map(value => value.trim()).filter(Boolean);
  return new Set([...DEFAULT_ALLOWED_ORIGINS, ...configured]);
}
function corsHeaders(origin: string) {
  return {
    ...(getAllowedOrigins().has(origin) ? { "Access-Control-Allow-Origin": origin } : {}),
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Vary": "Origin",
  };
}
function reply(body: Record<string, unknown>, status = 200, origin = "") {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders(origin), "Content-Type": "application/json" } });
}
async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}
Deno.serve(async req => {
  const origin = req.headers.get("origin") || "";
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(origin) });
  if (req.method !== "POST") return reply({ error: "Method not allowed" }, 405, origin);
  try {
    const { email: rawEmail, password, token, full_name: rawFullName } = await req.json();
    const email = String(rawEmail || "").trim().toLowerCase();
    const fullName = String(rawFullName || "").trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return reply({ error: "أدخل بريداً إلكترونياً صحيحاً." }, 400, origin);
    if (fullName.length < 2 || fullName.length > 80) return reply({ error: "أدخل الاسم الكامل للموظف (من حرفين إلى 80 حرفاً)." }, 400, origin);
    if (typeof password !== "string" || password.length < 8 || password.length > 72) return reply({ error: "كلمة المرور يجب أن تكون بين 8 و72 حرفاً." }, 400, origin);
    if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return reply({ error: "رابط الدعوة غير صالح." }, 400, origin);
    const url = Deno.env.get("SUPABASE_URL"), serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !serviceKey) return reply({ error: "إعدادات إنشاء حساب الموظف غير مكتملة على الخادم." }, 500, origin);
    const admin = createClient(url, serviceKey, { auth: { autoRefreshToken: false, persistSession: false } });
    const { data: invite, error: inviteError } = await admin.from("restaurant_staff_invites")
      .select("id, restaurant_id, expires_at, used_at, revoked_at").eq("token_hash", await sha256(token)).maybeSingle();
    if (inviteError) return reply({ error: "تعذر التحقق من الدعوة." }, 500, origin);
    if (!invite) return reply({ error: "الدعوة غير موجودة أو غير صالحة." }, 404, origin);
    if (invite.revoked_at) return reply({ error: "تم إلغاء هذه الدعوة." }, 410, origin);
    if (invite.used_at) return reply({ error: "تم استخدام هذه الدعوة مسبقاً." }, 409, origin);
    if (new Date(invite.expires_at).getTime() <= Date.now()) return reply({ error: "انتهت صلاحية الدعوة؛ اطلب رابطاً جديداً." }, 410, origin);
    const { data: subscription, error: subscriptionError } = await admin.from("subscriptions")
      .select("plan_type, status, payment_status, expires_at, trial_ends_at")
      .eq("restaurant_id", invite.restaurant_id).maybeSingle();
    if (subscriptionError) return reply({ error: "تعذر التحقق من صلاحية اشتراك المطعم." }, 500, origin);
    const isTrial = !subscription?.plan_type || subscription.plan_type === "trial";
    const expiryValue = isTrial
      ? (subscription?.trial_ends_at || subscription?.expires_at)
      : subscription?.expires_at;
    const expiryTime = expiryValue ? new Date(expiryValue).getTime() : 0;
    const subscriptionActive = subscription?.status === "active"
      && Number.isFinite(expiryTime) && expiryTime > Date.now()
      && (isTrial || subscription?.payment_status === "paid");
    if (!subscriptionActive) {
      return reply({ error: "اشتراك المطعم منتهٍ أو غير مدفوع. اطلب من صاحب المطعم تجديد الاشتراك أولاً." }, 403, origin);
    }
    const { error: createError } = await admin.auth.admin.createUser({
      email, password, email_confirm: true, user_metadata: { full_name: fullName }
    });
    if (createError) {
      const message = /already|registered|exists/i.test(createError.message)
        ? "هذا البريد مسجل مسبقاً. استخدم تسجيل الدخول بدلاً من إنشاء حساب جديد."
        : "تعذر إنشاء حساب الموظف. تحقق من البيانات وحاول مجدداً.";
      return reply({ error: message }, 409, origin);
    }
    return reply({ success: true }, 200, origin);
  } catch (_error) {
    return reply({ error: "تعذر إكمال إنشاء حساب الموظف." }, 400, origin);
  }
});
