import { createClient } from "npm:@supabase/supabase-js@2";

const corsHeaders = {
  "Access-Control-Allow-Origin": "https://ameerapp500-star.github.io",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
function reply(body: Record<string, unknown>, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { ...corsHeaders, "Content-Type": "application/json" } });
}
async function sha256(value: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), byte => byte.toString(16).padStart(2, "0")).join("");
}
Deno.serve(async req => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders });
  if (req.method !== "POST") return reply({ error: "Method not allowed" }, 405);
  try {
    const { email: rawEmail, password, token, full_name: rawFullName } = await req.json();
    const email = String(rawEmail || "").trim().toLowerCase();
    const fullName = String(rawFullName || "").trim();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return reply({ error: "أدخل بريداً إلكترونياً صحيحاً." }, 400);
    if (fullName.length < 2 || fullName.length > 80) return reply({ error: "أدخل الاسم الكامل للموظف (من حرفين إلى 80 حرفاً)." }, 400);
    if (typeof password !== "string" || password.length < 8 || password.length > 72) return reply({ error: "كلمة المرور يجب أن تكون بين 8 و72 حرفاً." }, 400);
    if (typeof token !== "string" || !/^[0-9a-f]{64}$/.test(token)) return reply({ error: "رابط الدعوة غير صالح." }, 400);
    const url = Deno.env.get("SUPABASE_URL"), serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
    if (!url || !serviceKey) return reply({ error: "إعدادات إنشاء حساب الموظف غير مكتملة على الخادم." }, 500);
    const admin = createClient(url, serviceKey, { auth: { autoRefreshToken: false, persistSession: false } });
    const { data: invite, error: inviteError } = await admin.from("restaurant_staff_invites")
      .select("id, expires_at, used_at, revoked_at").eq("token_hash", await sha256(token)).maybeSingle();
    if (inviteError) return reply({ error: "تعذر التحقق من الدعوة." }, 500);
    if (!invite) return reply({ error: "الدعوة غير موجودة أو غير صالحة." }, 404);
    if (invite.revoked_at) return reply({ error: "تم إلغاء هذه الدعوة." }, 410);
    if (invite.used_at) return reply({ error: "تم استخدام هذه الدعوة مسبقاً." }, 409);
    if (new Date(invite.expires_at).getTime() <= Date.now()) return reply({ error: "انتهت صلاحية الدعوة؛ اطلب رابطاً جديداً." }, 410);
    const { error: createError } = await admin.auth.admin.createUser({
      email, password, email_confirm: true, user_metadata: { full_name: fullName }
    });
    if (createError) {
      const message = /already|registered|exists/i.test(createError.message)
        ? "هذا البريد مسجل مسبقاً. استخدم تسجيل الدخول بدلاً من إنشاء حساب جديد."
        : "تعذر إنشاء حساب الموظف. تحقق من البيانات وحاول مجدداً.";
      return reply({ error: message }, 409);
    }
    return reply({ success: true });
  } catch (_error) {
    return reply({ error: "تعذر إكمال إنشاء حساب الموظف." }, 400);
  }
});
