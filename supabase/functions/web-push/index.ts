import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2";
import webpush from "npm:web-push@3.6.7";
const DEFAULT_ALLOWED_ORIGINS = [
  "https://ameer-restaurants-menu-test.pages.dev",
  "https://77538e84.ameer-restaurants-menu-test.pages.dev",
  "https://test-owner-subscription-remi.ameer-restaurants-menu-test.pages.dev",
  "https://bff9f2c7.ameer-restaurants-menu-test.pages.dev",
  "https://ameerapp500-star.github.io",
];
function getAllowedOrigins() {
  const configured = (Deno.env.get("WEB_PUSH_ALLOWED_ORIGINS") || "")
    .split(",").map(value => value.trim()).filter(Boolean);
  return new Set([...DEFAULT_ALLOWED_ORIGINS, ...configured]);
}
function corsHeaders(origin: string) {
  return {
    ...(origin && getAllowedOrigins().has(origin) ? { "Access-Control-Allow-Origin": origin } : {}),
    "Access-Control-Allow-Headers": "authorization, apikey, x-client-info, content-type, x-ameer-push-hook",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin",
  };
}
const reply=(body:unknown,status=200,origin="")=>new Response(JSON.stringify(body),{status,headers:{...corsHeaders(origin),"Content-Type":"application/json"}});
const url=Deno.env.get("SUPABASE_URL")!;
let secretKeys:any={};try{secretKeys=JSON.parse(Deno.env.get("SUPABASE_SECRET_KEYS")||"{}");}catch{}
const service=Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")||secretKeys.service_role||"";
const anon=Deno.env.get("SUPABASE_ANON_KEY")||Deno.env.get("SUPABASE_PUBLISHABLE_KEY")||"";
const publicKey=Deno.env.get("VAPID_PUBLIC_KEY")||"",privateKey=Deno.env.get("VAPID_PRIVATE_KEY")||"";
const rawSubject=Deno.env.get("VAPID_SUBJECT")||"";
const subject=rawSubject.includes(":")?rawSubject:(rawSubject.includes("@")?"mailto:"+rawSubject:rawSubject);
const admin=createClient(url,service,{auth:{persistSession:false,autoRefreshToken:false}});
function validSubscription(s:any){return s&&typeof s.endpoint==="string"&&s.endpoint.startsWith("https://")&&typeof s.keys?.p256dh==="string"&&typeof s.keys?.auth==="string";}
Deno.serve(async(req:Request)=>{
 const origin=req.headers.get("origin")||"";
 const allowed=!origin||getAllowedOrigins().has(origin);
 const respond=(body:unknown,status=200)=>reply(body,status,origin);
 if(!allowed)return new Response("Origin not allowed",{status:403,headers:{"Vary":"Origin"}});
 if(req.method==="OPTIONS")return new Response("ok",{headers:corsHeaders(origin)});
 if(req.method==="GET")return respond({publicKey:publicKey||null,configured:Boolean(publicKey&&privateKey&&subject)});
 if(req.method!=="POST")return respond({error:"Method not allowed"},405);
 try{
  const body=await req.json();const hook=req.headers.get("x-ameer-push-hook");
  if(hook){
   if(!service)return respond({error:"Server service credential unavailable"},503);
   const {data:expected,error}=await admin.rpc("get_ameer_web_push_hook_secret");
   if(error){console.error("Web Push hook secret lookup failed",error.message);return respond({error:"Hook verification unavailable"},503);}
   if(!expected||hook!==expected)return respond({error:"Unauthorized hook"},401);
   if(!publicKey||!privateKey||!subject)return respond({error:"VAPID secrets are not configured"},503);
   webpush.setVapidDetails(subject,publicKey,privateKey);
   const audience=body.audience==="owner"?"owner":body.audience==="superadmin"?"superadmin":null;
   if(!audience)return respond({error:"Invalid audience"},400);
   let q=admin.from("web_push_subscriptions").select("endpoint,subscription").eq("audience",audience);
   if(audience==="owner"){if(typeof body.restaurant_id!=="string")return respond({error:"Missing restaurant"},400);q=q.eq("restaurant_id",body.restaurant_id);}
   const {data:rows,error:queryError}=await q.limit(500);if(queryError){console.error("Web Push subscriptions query failed",queryError.message);return respond({error:"Could not load push subscriptions"},500);}
   const payload=JSON.stringify(body.payload||{title:"أمير للمطاعم",body:"لديك إشعار جديد."}),stale:string[]=[];
   const results=await Promise.allSettled((rows||[]).map(async row=>{try{await webpush.sendNotification(row.subscription,payload,{TTL:3600});}catch(e:any){if(e?.statusCode===404||e?.statusCode===410)stale.push(row.endpoint);else throw e;}}));
   if(stale.length)await admin.from("web_push_subscriptions").delete().in("endpoint",stale);
   return respond({success:true,sent:results.filter(x=>x.status==="fulfilled").length,stale:stale.length});
  }
  const token=(req.headers.get("Authorization")||"").replace(/^Bearer\s+/i,"");if(!token)return respond({error:"Authentication required"},401);
  const userClient=createClient(url,anon,{global:{headers:{Authorization:"Bearer "+token}},auth:{persistSession:false,autoRefreshToken:false}});
  const {data:{user},error:userError}=await userClient.auth.getUser(token);if(userError||!user)return respond({error:"Invalid session"},401);
  if(body.action==="test-send"){
   if(body.audience!=="owner"||typeof body.restaurant_id!=="string")return respond({error:"Invalid test target"},400);
   if(!service)return respond({error:"Server service credential unavailable"},503);
   if(!publicKey||!privateKey||!subject)return respond({error:"VAPID secrets are not configured"},503);
   const {data:restaurant,error:restaurantError}=await admin.from("restaurants").select("id,owner_id,name,slug").eq("id",body.restaurant_id).maybeSingle();
   if(restaurantError||!restaurant)return respond({error:"Restaurant not found"},404);
   if(restaurant.owner_id!==user.id)return respond({error:"Owner access required"},403);
   const {data:rows,error:queryError}=await admin.from("web_push_subscriptions").select("endpoint,subscription").eq("audience","owner").eq("restaurant_id",body.restaurant_id).limit(100);
   if(queryError){console.error("Test push subscriptions query failed",queryError.message);return respond({error:"Could not load push subscriptions"},500);}
   webpush.setVapidDetails(subject,publicKey,privateKey);
   const payload=JSON.stringify({
    title:"[اختبار] تنبيه اشتراك — أمير للمطاعم",
    body:"هذا إشعار تجريبي للتأكد من وصول Push. لم يتم تغيير اشتراك مطعمك.",
    url:"https://ameer-restaurants-menu-test.pages.dev/admin.html?r="+encodeURIComponent(restaurant.slug||""),
    tag:"ameer-subscription-reminder-test-"+body.restaurant_id+"-"+Date.now()
   });
   const outcomes=await Promise.allSettled((rows||[]).map(row=>webpush.sendNotification(row.subscription,payload,{TTL:300})));
   const sent=outcomes.filter(x=>x.status==="fulfilled").length;
   const failed=outcomes.length-sent;
   return respond({success:true,sent,failed,registered:outcomes.length});
  }
  if(body.action==="subscribe"){
   if(!validSubscription(body.subscription))return respond({error:"Invalid push subscription"},400);
   const audience=body.audience;
   if(audience==="owner"){
    if(typeof body.restaurant_id!=="string")return respond({error:"Restaurant required"},400);
    const {data:r,error}=await admin.from("restaurants").select("id,owner_id").eq("id",body.restaurant_id).maybeSingle();
    if(error||!r||r.owner_id!==user.id)return respond({error:"Owner access required"},403);
   }else if(audience==="superadmin"){
    const {data:r,error}=await userClient.from("super_admins").select("user_id").eq("user_id",user.id).maybeSingle();if(error){console.error("Super admin verification failed",error.message);return respond({error:"Could not verify super admin access"},500);}if(!r)return respond({error:"Super admin access required"},403);
   }else return respond({error:"Invalid audience"},400);
   const {error}=await admin.from("web_push_subscriptions").upsert({endpoint:body.subscription.endpoint,user_id:user.id,audience,restaurant_id:audience==="owner"?body.restaurant_id:null,subscription:body.subscription,updated_at:new Date().toISOString()},{onConflict:"endpoint"});
   if(error){console.error("Web Push subscription save failed",error.message);return respond({error:"Could not save subscription"},500);}return respond({success:true});
  }
  if(body.action==="unsubscribe"){if(typeof body.endpoint!=="string")return respond({error:"Endpoint required"},400);const {error}=await admin.from("web_push_subscriptions").delete().eq("endpoint",body.endpoint).eq("user_id",user.id);if(error)return respond({error:"Could not remove subscription"},500);return respond({success:true});}
  return respond({error:"Unknown action"},400);
 }catch(e){console.error("Unexpected Web Push error",e);return respond({error:"Unexpected Web Push error"},500);}
});