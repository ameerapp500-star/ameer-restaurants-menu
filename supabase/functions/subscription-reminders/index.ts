import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";

const projectUrl = Deno.env.get("SUPABASE_URL")!;
let secretKeys: Record<string, string> = {};
try { secretKeys = JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS") || "{}"); } catch {}
const serviceKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY") || secretKeys.service_role || "";
const admin = createClient(projectUrl, serviceKey, {
  auth: { persistSession: false, autoRefreshToken: false },
});

type SubscriptionRow = {
  id: string;
  restaurant_id: string;
  plan_type: string;
  status: string;
  payment_status: string;
  expires_at: string | null;
  restaurants: { name?: string | null; slug?: string | null } | null;
};

const response = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });

Deno.serve(async (req: Request) => {
  if (req.method !== "POST") return response({ error: "Method not allowed" }, 405);
  if (!serviceKey) return response({ error: "Service credential unavailable" }, 503);

  try {
    const suppliedHook = req.headers.get("x-ameer-push-hook") || "";
    const { data: expectedHook, error: hookError } = await admin.rpc("get_ameer_web_push_hook_secret");
    if (hookError || !expectedHook || suppliedHook !== expectedHook) {
      return response({ error: "Unauthorized" }, 401);
    }

    const now = new Date();
    const sevenDays = new Date(now.getTime() + 7 * 24 * 60 * 60 * 1000);
    const { data, error } = await admin
      .from("subscriptions")
      .select("id,restaurant_id,plan_type,status,payment_status,expires_at,restaurants!inner(name,slug)")
      .in("status", ["active", "expired"])
      .eq("payment_status", "paid")
      .neq("plan_type", "trial")
      .not("expires_at", "is", null)
      .lte("expires_at", sevenDays.toISOString())
      .limit(1000);

    if (error) {
      console.error("Could not load subscriptions for reminders", error.message);
      return response({ error: "Could not load subscriptions" }, 500);
    }

    const results = { scanned: (data || []).length, created: 0, pushDispatched: 0, errors: 0 };
    for (const raw of (data || []) as unknown as SubscriptionRow[]) {
      if (!raw.expires_at || !raw.restaurant_id) continue;
      const expiresAt = new Date(raw.expires_at);
      if (!Number.isFinite(expiresAt.getTime())) continue;

      const events: Array<{ type: "ending_7d" | "ending_2d" | "expired"; title: string; detail: string }> = [];
      const restaurantName = raw.restaurants?.name || "مطعمك";
      const remaining = expiresAt.getTime() - now.getTime();

      if (remaining <= 0) {
        events.push({
          type: "expired",
          title: "انتهى اشتراك المطعم",
          detail: "انتهى اشتراكك، جدّد الباقة التي تريدها للاستمرار بالخدمة",
        });
      } else {
        events.push({
          type: "ending_7d",
          title: "اشتراك المطعم يقترب من الانتهاء",
          detail: "باقي 7 أيام أو أقل على انتهاء الاشتراك. جدّد الباقة حتى تستمر الخدمة دون انقطاع.",
        });
        if (remaining <= 2 * 24 * 60 * 60 * 1000) {
          events.push({
            type: "ending_2d",
            title: "تذكير: بقي يومان على انتهاء الاشتراك",
            detail: "باقي يومان أو أقل. جدّد الباقة الآن لتجنب توقف الخدمة.",
          });
        }
      }

      for (const event of events) {
        const { data: inserted, error: insertError } = await admin
          .from("owner_subscription_notifications")
          .upsert({
            restaurant_id: raw.restaurant_id,
            subscription_expires_at: raw.expires_at,
            event_type: event.type,
            title: event.title,
            detail: event.detail,
          }, {
            onConflict: "restaurant_id,event_type,subscription_expires_at",
            ignoreDuplicates: true,
          })
          .select("id")
          .maybeSingle();

        if (insertError) {
          console.error("Could not create subscription notification", insertError.message);
          results.errors++;
          continue;
        }

        let notificationId = inserted?.id;
        if (!notificationId) {
          const { data: existing, error: existingError } = await admin
            .from("owner_subscription_notifications")
            .select("id,push_dispatched_at")
            .eq("restaurant_id", raw.restaurant_id)
            .eq("subscription_expires_at", raw.expires_at)
            .eq("event_type", event.type)
            .maybeSingle();
          if (existingError || !existing) {
            results.errors++;
            continue;
          }
          if (existing.push_dispatched_at) continue;
          notificationId = existing.id;
        } else {
          results.created++;
        }

        const pushResponse = await fetch(projectUrl + "/functions/v1/web-push", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "x-ameer-push-hook": expectedHook,
          },
          body: JSON.stringify({
            audience: "owner",
            restaurant_id: raw.restaurant_id,
            payload: {
              title: event.title + " — " + restaurantName,
              body: event.detail,
              url: "https://ameer-restaurants-menu-test.pages.dev/admin.html?r=" +
                encodeURIComponent(raw.restaurants?.slug || ""),
              tag: "ameer-subscription-" + event.type + "-" + raw.restaurant_id + "-" +
                expiresAt.getTime(),
            },
          }),
        });

        if (!pushResponse.ok) {
          console.error("Could not dispatch subscription push", pushResponse.status);
          results.errors++;
          continue;
        }

        const { error: markError } = await admin
          .from("owner_subscription_notifications")
          .update({ push_dispatched_at: new Date().toISOString() })
          .eq("id", notificationId);
        if (markError) {
          console.error("Could not mark push dispatch", markError.message);
          results.errors++;
        } else {
          results.pushDispatched++;
        }
      }
    }

    return response({ success: true, ...results });
  } catch (error) {
    console.error("Unexpected subscription reminder failure", error);
    return response({ error: "Unexpected subscription reminder failure" }, 500);
  }
});
