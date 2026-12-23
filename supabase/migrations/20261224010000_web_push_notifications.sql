create extension if not exists pg_net with schema extensions;
create table if not exists public.web_push_subscriptions(
 endpoint text primary key,user_id uuid not null references auth.users(id) on delete cascade,
 audience text not null check(audience in('owner','superadmin')),
 restaurant_id uuid references public.restaurants(id) on delete cascade,
 subscription jsonb not null,created_at timestamptz not null default now(),updated_at timestamptz not null default now(),
 check((audience='owner' and restaurant_id is not null) or (audience='superadmin' and restaurant_id is null))
);
create index if not exists web_push_owner_idx on public.web_push_subscriptions(restaurant_id,audience);
alter table public.web_push_subscriptions enable row level security;
revoke all on public.web_push_subscriptions from anon,authenticated;
do $$ begin if not exists(select 1 from vault.secrets where name='ameer_web_push_hook_secret') then
 perform vault.create_secret(encode(gen_random_bytes(32),'hex'),'ameer_web_push_hook_secret','Internal database-to-edge Web Push hook');
end if; end $$;
create or replace function public.get_ameer_web_push_hook_secret() returns text language sql security definer set search_path=public,vault,pg_temp as $$
 select decrypted_secret from vault.decrypted_secrets where name='ameer_web_push_hook_secret' limit 1 $$;
revoke all on function public.get_ameer_web_push_hook_secret() from public,anon,authenticated;
grant execute on function public.get_ameer_web_push_hook_secret() to service_role;
create or replace function public.dispatch_ameer_web_push(p_audience text,p_restaurant_id uuid,p_payload jsonb) returns void
language plpgsql security definer set search_path=public,vault,net,pg_temp as $$
declare h text; begin select decrypted_secret into h from vault.decrypted_secrets where name='ameer_web_push_hook_secret' limit 1;
if h is null then return; end if;
perform net.http_post(url:='https://ndthxabscezowspddxbn.supabase.co/functions/v1/web-push',
headers:=jsonb_build_object('Content-Type','application/json','x-ameer-push-hook',h),
body:=jsonb_build_object('audience',p_audience,'restaurant_id',p_restaurant_id,'payload',p_payload),timeout_milliseconds:=5000);
exception when others then raise warning 'AMEER Web Push dispatch failed: %',sqlerrm; end $$;
revoke all on function public.dispatch_ameer_web_push(text,uuid,jsonb) from public,anon,authenticated;
create or replace function public.web_push_on_new_order() returns trigger language plpgsql security definer set search_path=public,pg_temp as $$
declare sl text; nm text; begin select slug,name into sl,nm from public.restaurants where id=new.restaurant_id;
perform public.dispatch_ameer_web_push('owner',new.restaurant_id,jsonb_build_object('title','طلب جديد — '||coalesce(nm,'مطعمك'),
'body','وصلك طلب جديد من '||coalesce(new.customer_name,'زبون')||' بقيمة '||coalesce(new.total::text,'0'),
'url','https://ameerapp500-star.github.io/ameer-restaurants-menu/admin.html?r='||coalesce(sl,'')||'#t-orders','tag','ameer-order-'||new.id));return new;end $$;
drop trigger if exists web_push_new_order on public.restaurant_orders;
create trigger web_push_new_order after insert on public.restaurant_orders for each row when(new.status='pending') execute function public.web_push_on_new_order();
create or replace function public.web_push_on_new_application() returns trigger language plpgsql security definer set search_path=public,pg_temp as $$
begin if new.status='pending' then perform public.dispatch_ameer_web_push('superadmin',null,jsonb_build_object('title','طلب انضمام مطعم جديد',
'body',coalesce(new.business_name,'مطعم جديد')||' · '||coalesce(new.requested_slug,''),'url','https://ameerapp500-star.github.io/ameer-restaurants-menu/superadmin.html#applications','tag','ameer-application-'||new.id));end if;return new;end $$;
drop trigger if exists web_push_new_application on public.restaurant_applications;
create trigger web_push_new_application after insert on public.restaurant_applications for each row execute function public.web_push_on_new_application();
create or replace function public.web_push_on_subscription_change() returns trigger language plpgsql security definer set search_path=public,pg_temp as $$
declare nm text;begin if new.plan_type<>'trial' and new.status='active' and new.payment_status<>'paid' then
select name into nm from public.restaurants where id=new.restaurant_id;
perform public.dispatch_ameer_web_push('superadmin',null,jsonb_build_object('title','اشتراك بانتظار تأكيد الدفع','body',coalesce(nm,'مطعم')||' · يحتاج مراجعة الدفع',
'url','https://ameerapp500-star.github.io/ameer-restaurants-menu/superadmin.html#restaurants','tag','ameer-payment-'||new.id));end if;return new;end $$;
drop trigger if exists web_push_subscription_change on public.subscriptions;
create trigger web_push_subscription_change after insert or update of plan_type,status,payment_status on public.subscriptions for each row execute function public.web_push_on_subscription_change();