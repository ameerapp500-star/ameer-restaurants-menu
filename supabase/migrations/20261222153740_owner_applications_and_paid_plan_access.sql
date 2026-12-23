begin;

alter table public.subscriptions
  add column if not exists billing_period text not null default 'monthly';

alter table public.subscriptions
  drop constraint if exists subscriptions_plan_type_check;
alter table public.subscriptions
  add constraint subscriptions_plan_type_check
  check (plan_type in ('trial','basic','pro','premium'));

alter table public.subscriptions
  drop constraint if exists subscriptions_billing_period_check;
alter table public.subscriptions
  add constraint subscriptions_billing_period_check
  check (billing_period in ('monthly','yearly'));

create table if not exists public.restaurant_applications (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  contact_email text not null default '' check(length(trim(contact_email)) between 5 and 254),
  business_name text not null check(length(trim(business_name)) between 2 and 160),
  requested_slug text not null check(requested_slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  phone text not null check(length(trim(phone)) between 5 and 40),
  city text not null check(length(trim(city)) between 2 and 100),
  business_type text not null check(length(trim(business_type)) between 2 and 100),
  details text not null default '' check(length(details) <= 1200),
  status text not null default 'pending' check(status in ('pending','approved','rejected')),
  review_note text,
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create index if not exists restaurant_applications_status_created_idx
  on public.restaurant_applications(status, created_at desc);
create index if not exists restaurant_applications_user_created_idx
  on public.restaurant_applications(user_id, created_at desc);
create unique index if not exists restaurant_applications_one_pending_per_user
  on public.restaurant_applications(user_id) where status='pending';

alter table public.restaurant_applications enable row level security;
drop policy if exists restaurant_applications_own_insert on public.restaurant_applications;
create policy restaurant_applications_own_insert
  on public.restaurant_applications for insert to authenticated
  with check (
    user_id = (select auth.uid())
    and status = 'pending'
    and reviewed_by is null
    and reviewed_at is null
  );
drop policy if exists restaurant_applications_read_own_or_admin on public.restaurant_applications;
create policy restaurant_applications_read_own_or_admin
  on public.restaurant_applications for select to authenticated
  using (user_id = (select auth.uid()) or public.is_super_admin());

create or replace function public.get_public_restaurant_status(p_restaurant_id uuid)
returns boolean
language sql stable security definer
set search_path=public,pg_temp
as $function$
  select exists (
    select 1 from public.subscriptions s
    where s.restaurant_id=p_restaurant_id
      and s.status='active'
      and coalesce(case when s.plan_type='trial' then s.trial_ends_at else s.expires_at end,s.expires_at)>now()
      and (s.plan_type='trial' or s.payment_status='paid')
  );
$function$;

create or replace function public.get_public_restaurant(p_slug text)
returns table(id uuid, slug text, name text)
language sql stable security definer
set search_path=public,pg_temp
as $function$
  select r.id,r.slug::text,r.name::text
  from public.restaurants r
  where r.slug=lower(trim(p_slug))
    and public.get_public_restaurant_status(r.id)
  limit 1;
$function$;

create or replace function public.get_public_popular_items(p_restaurant_id uuid)
returns table(item_id text,item_name text,rank_order integer)
language sql stable security definer
set search_path=public,pg_temp
as $function$
  with expanded as (
    select nullif(e.item->>'id','') item_id,nullif(e.item->>'name','') item_name,
      greatest(1,least(case when coalesce(e.item->>'qty','') ~ '^[0-9]{1,6}$' then (e.item->>'qty')::integer else 1 end,1000)) qty
    from public.restaurant_orders o
    cross join lateral jsonb_array_elements(case when jsonb_typeof(o.items)='array' then o.items else '[]'::jsonb end) e(item)
    where o.restaurant_id=p_restaurant_id and coalesce(o.status,'') not in ('cancelled','unavailable')
      and public.get_public_restaurant_status(o.restaurant_id)
  ), totals as (
    select item_id,item_name,sum(qty) total_qty from expanded
    where item_id is not null or item_name is not null group by item_id,item_name
  )
  select t.item_id,t.item_name,row_number() over(order by t.total_qty desc,t.item_name)::integer
  from totals t order by t.total_qty desc,t.item_name limit 100;
$function$;

create or replace function private.validate_public_order(
  p_restaurant_id uuid,p_items jsonb,p_total numeric,p_order_type text
)
returns boolean
language plpgsql
security invoker
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare
  v_menu jsonb; v_item jsonb; v_menu_item jsonb; v_variant jsonb;
  v_qty integer; v_price numeric; v_expected numeric:=0; v_fee numeric:=0;
  v_variant_label text; v_raw text;
begin
  if p_restaurant_id is null or p_total is null or p_total<0
    or p_order_type not in ('delivery','pickup','dine_in')
    or jsonb_typeof(p_items)<>'array'
    or jsonb_array_length(p_items)<1 or jsonb_array_length(p_items)>100 then
    return false;
  end if;
  if not public.get_public_restaurant_status(p_restaurant_id) then return false; end if;
  select m.data into v_menu from public.restaurant_menus m where m.restaurant_id=p_restaurant_id;
  if v_menu is null or jsonb_typeof(v_menu->'items')<>'array' then return false; end if;
  if coalesce((v_menu->'restaurant'->>'orderingEnabled')::boolean,true)=false then return false; end if;
  for v_item in select value from jsonb_array_elements(p_items) loop
    if coalesce(v_item->>'qty','') !~ '^[1-9][0-9]{0,2}$' then return false; end if;
    v_qty:=(v_item->>'qty')::integer;
    if v_qty>100 then return false; end if;
    select value into v_menu_item from jsonb_array_elements(v_menu->'items')
      where value->>'id'=v_item->>'id' limit 1;
    if v_menu_item is null or coalesce((v_menu_item->>'available')::boolean,true)=false
      or coalesce(v_item->>'name','')<>coalesce(v_menu_item->>'name','') then return false; end if;
    v_variant_label:=coalesce(v_item->>'variant','');
    v_variant:=null;
    if jsonb_typeof(v_menu_item->'variants')='array' and jsonb_array_length(v_menu_item->'variants')>0 then
      select value into v_variant from jsonb_array_elements(v_menu_item->'variants')
        where value->>'label'=v_variant_label limit 1;
      if v_variant is null then return false; end if;
      v_price:=coalesce(nullif(v_variant->>'price','')::numeric,0);
      if v_price<=0 then v_price:=coalesce(nullif(v_menu_item->>'price','')::numeric,0); end if;
    else
      if v_variant_label<>'' then return false; end if;
      v_price:=coalesce(nullif(v_menu_item->>'price','')::numeric,0);
    end if;
    if v_price<=0 then
      v_raw:=substring(coalesce(v_menu_item->>'name','') from '\(([0-9][0-9,]*)\)');
      if v_raw is not null then v_price:=replace(v_raw,',','')::numeric; end if;
    end if;
    if v_price<=0 or coalesce(nullif(v_item->>'price','')::numeric,-1)<>v_price then return false; end if;
    v_expected:=v_expected+(v_price*v_qty);
    v_menu_item:=null;
  end loop;
  if p_order_type='delivery' then
    v_fee:=greatest(coalesce(nullif(v_menu->'restaurant'->>'deliveryFee','')::numeric,0),0);
  end if;
  return p_total=v_expected+v_fee;
exception when others then return false;
end;
$function$;

revoke all on function private.validate_public_order(uuid,jsonb,numeric,text) from public;
grant execute on function private.validate_public_order(uuid,jsonb,numeric,text) to anon,authenticated;

create or replace function public.approve_restaurant_application(p_application_id uuid)
returns table(restaurant_id uuid,slug text)
language plpgsql
security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare
  v_app public.restaurant_applications%rowtype;
  v_restaurant_id uuid;
  v_now timestamptz:=now();
  v_trial_end timestamptz:=now()+interval '7 days';
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  select * into v_app from public.restaurant_applications
    where id=p_application_id and status='pending' for update;
  if not found then raise exception 'Application not found or already reviewed'; end if;
  if exists(select 1 from public.restaurants r where r.slug=v_app.requested_slug) then
    raise exception 'Requested restaurant link is already in use';
  end if;
  insert into public.restaurants(name,slug,owner_id)
    values(v_app.business_name,v_app.requested_slug,v_app.user_id)
    returning id into v_restaurant_id;
  insert into public.restaurant_menus(restaurant_id,data,updated_at)
    values(v_restaurant_id,jsonb_build_object(
      'restaurant',jsonb_build_object('name',v_app.business_name,'phone',v_app.phone,
        'whatsapp',regexp_replace(v_app.phone,'\D','','g'),'currency','د.ع',
        'hours','09:00 - 23:59','orderingEnabled',true),
      'categories','[]'::jsonb,'items','[]'::jsonb),v_now);
  insert into public.subscriptions(restaurant_id,plan_type,billing_period,status,
    trial_started_at,trial_ends_at,expires_at,payment_status,payment_method,payment_note)
    values(v_restaurant_id,'trial','monthly','active',v_now,v_trial_end,v_trial_end,'pending','cash','تجربة مجانية لمدة 7 أيام');
  update public.restaurant_applications set status='approved',reviewed_by=auth.uid(),
    reviewed_at=v_now,updated_at=v_now where id=v_app.id;
  return query select v_restaurant_id,v_app.requested_slug;
end;
$function$;

create or replace function public.reject_restaurant_application(p_application_id uuid,p_review_note text default null)
returns boolean
language plpgsql
security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare v_rows integer;
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  update public.restaurant_applications set status='rejected',
    review_note=left(coalesce(p_review_note,''),1000),reviewed_by=auth.uid(),
    reviewed_at=now(),updated_at=now()
  where id=p_application_id and status='pending';
  get diagnostics v_rows=row_count;
  return v_rows=1;
end;
$function$;

revoke all on function public.approve_restaurant_application(uuid) from public,anon;
grant execute on function public.approve_restaurant_application(uuid) to authenticated;
revoke all on function public.reject_restaurant_application(uuid,text) from public,anon;
grant execute on function public.reject_restaurant_application(uuid,text) to authenticated;

commit;
