-- AMEER Restaurants Menu: public RLS hardening
-- REVIEWED DRAFT ONLY. Test on staging before applying to production.
-- Transactional migration with schema and admin-helper preflight checks.

begin;

do $preflight$
declare
  missing_columns text;
  order_code_max_length integer;
  trial_type text;
  expiry_type text;
begin
  if to_regclass('public.restaurants') is null
     or to_regclass('public.restaurant_menus') is null
     or to_regclass('public.restaurant_orders') is null
     or to_regclass('public.restaurant_reviews') is null
     or to_regclass('public.restaurant_stats') is null
     or to_regclass('public.site_issues') is null
     or to_regclass('public.subscriptions') is null
     or to_regclass('public.super_admins') is null then
    raise exception 'Security migration stopped: one or more expected public tables are missing.';
  end if;

  select string_agg(req.table_name || '.' || req.column_name, ', ')
    into missing_columns
  from (values
    ('restaurants','id'),('restaurants','slug'),('restaurants','name'),('restaurants','owner_id'),
    ('restaurant_menus','restaurant_id'),('restaurant_menus','data'),
    ('restaurant_orders','restaurant_id'),('restaurant_orders','order_code'),('restaurant_orders','items'),
    ('restaurant_orders','status'),('restaurant_orders','eta_minutes'),('restaurant_orders','created_at'),
    ('restaurant_orders','order_type'),('restaurant_orders','customer_name'),('restaurant_orders','customer_phone'),
    ('restaurant_orders','customer_address'),('restaurant_orders','total'),('restaurant_orders','notes'),
    ('restaurant_reviews','restaurant_id'),('restaurant_reviews','rating'),('restaurant_reviews','is_approved'),('restaurant_reviews','created_at'),
    ('restaurant_reviews','customer_name'),('restaurant_reviews','customer_phone'),('restaurant_reviews','comment'),
    ('restaurant_stats','restaurant_id'),
    ('site_issues','restaurant_id'),('site_issues','message'),('site_issues','status'),('site_issues','created_at'),
    ('site_issues','source'),('site_issues','issue_type'),('site_issues','page_url'),('site_issues','device_info'),
    ('subscriptions','restaurant_id'),('subscriptions','status'),('subscriptions','plan_type'),
    ('subscriptions','trial_ends_at'),('subscriptions','expires_at'),
    ('super_admins','user_id')
  ) as req(table_name, column_name)
  where not exists (
    select 1 from information_schema.columns c
    where c.table_schema='public'
      and c.table_name=req.table_name
      and c.column_name=req.column_name
  );

  if missing_columns is not null then
    raise exception 'Security migration stopped: missing required columns: %', missing_columns;
  end if;

  if (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurants' and column_name='id') <> 'uuid'
     or (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurants' and column_name='owner_id') <> 'uuid'
     or (select data_type from information_schema.columns
      where table_schema='public' and table_name='super_admins' and column_name='user_id') <> 'uuid' then
    raise exception 'Security migration stopped: restaurants.id, restaurants.owner_id and super_admins.user_id must be UUID.';
  end if;

  if exists (
    select 1 from information_schema.columns
    where table_schema='public'
      and table_name in ('restaurant_menus','restaurant_orders','restaurant_reviews','restaurant_stats','site_issues','subscriptions')
      and column_name='restaurant_id'
      and data_type <> 'uuid'
  ) then
    raise exception 'Security migration stopped: all restaurant_id columns must be UUID.';
  end if;

  if (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurant_orders' and column_name='items') <> 'jsonb' then
    raise exception 'Security migration stopped: restaurant_orders.items must be JSONB.';
  end if;

  if (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurant_orders' and column_name='total') <> 'numeric' then
    raise exception 'Security migration stopped: restaurant_orders.total must be NUMERIC.';
  end if;

  if (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurant_reviews' and column_name='is_approved') <> 'boolean' then
    raise exception 'Security migration stopped: restaurant_reviews.is_approved must be boolean.';
  end if;

  if (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurant_orders' and column_name='order_code')
      not in ('text','character varying','character') then
    raise exception 'Security migration stopped: restaurant_orders.order_code must be a text column.';
  end if;

  select character_maximum_length into order_code_max_length
  from information_schema.columns
  where table_schema='public' and table_name='restaurant_orders' and column_name='order_code';

  if order_code_max_length is not null and order_code_max_length < 20 then
    raise exception 'Security migration stopped: restaurant_orders.order_code must allow at least 20 characters.';
  end if;

  select data_type into trial_type
  from information_schema.columns
  where table_schema='public' and table_name='subscriptions' and column_name='trial_ends_at';

  select data_type into expiry_type
  from information_schema.columns
  where table_schema='public' and table_name='subscriptions' and column_name='expires_at';

  if trial_type <> expiry_type then
    raise exception 'Security migration stopped: subscriptions.trial_ends_at and expires_at must use compatible types.';
  end if;

  if exists (
    select 1 from public.restaurants
    group by slug having count(*) > 1
  ) then
    raise exception 'Security migration stopped: duplicate restaurant slugs must be resolved first.';
  end if;

  if exists (
    select 1 from public.subscriptions
    group by restaurant_id having count(*) > 1
  ) then
    raise exception 'Security migration stopped: multiple subscription rows exist for a restaurant; reconcile them before applying.';
  end if;

  if to_regprocedure('public.is_super_admin()') is null then
    raise exception 'Security migration stopped: public.is_super_admin() is missing.';
  end if;

  if to_regprocedure('public.verify_restaurant_pin(text,text)') is null then
    raise exception 'Security migration stopped: public.verify_restaurant_pin(text,text) is missing.';
  end if;

  if (select p.prorettype from pg_proc p
      where p.oid = to_regprocedure('public.is_super_admin()')) <> 'boolean'::regtype then
    raise exception 'Security migration stopped: public.is_super_admin() must return boolean.';
  end if;

  if not exists (
    select 1 from pg_proc p
    where p.oid = to_regprocedure('public.is_super_admin()')
      and p.prosecdef = true
  ) then
    raise exception 'Security migration stopped: is_super_admin() must be SECURITY DEFINER.';
  end if;
end;
$preflight$;

-- Lock the existing admin helper to trusted schemas, with pg_temp explicitly last.
-- Its function body and membership check are preserved.
alter function public.is_super_admin() set search_path = public, pg_temp;
revoke all on function public.is_super_admin() from public, anon;
grant execute on function public.is_super_admin() to authenticated;

-- PIN was a public pre-login verification oracle. The admin UI now uses Supabase Auth
-- and checks restaurant ownership before granting access, so client roles need no PIN RPC.
revoke all on function public.verify_restaurant_pin(text, text) from public, anon, authenticated;

-- Aggregate platform KPIs only for authenticated super administrators.
create or replace function public.get_super_admin_kpis()
returns table (
  total_restaurants bigint,
  active_subscriptions bigint,
  expiring_soon bigint,
  total_visits bigint
)
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $function$
begin
  if not public.is_super_admin() then
    raise exception 'Not authorized to read platform KPIs.';
  end if;

  return query
  select
    (select count(*)::bigint from public.restaurants),
    (select count(*)::bigint
       from public.subscriptions s
      where s.status = 'active'
        and coalesce(case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end, s.expires_at) > now()),
    (select count(*)::bigint
       from public.subscriptions s
      where s.status = 'active'
        and coalesce(case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end, s.expires_at) > now()
        and coalesce(case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end, s.expires_at) <= now() + interval '7 days'),
    coalesce((select sum(st.visits_count)::bigint from public.restaurant_stats st), 0::bigint);
end;
$function$;

revoke all on function public.get_super_admin_kpis() from public, anon, authenticated;
grant execute on function public.get_super_admin_kpis() to authenticated;

do $verify_admin_search_path$
begin
  if not exists (
    select 1 from pg_proc p
    where p.oid = to_regprocedure('public.is_super_admin()')
      and p.prosecdef = true
      and coalesce(array_to_string(p.proconfig, ','), '') like '%search_path=public, pg_temp%'
  ) then
    raise exception 'Security migration stopped: failed to lock is_super_admin() search_path.';
  end if;

  if has_function_privilege('anon', 'public.verify_restaurant_pin(text,text)', 'EXECUTE')
     or has_function_privilege('authenticated', 'public.verify_restaurant_pin(text,text)', 'EXECUTE') then
    raise exception 'Security migration stopped: verify_restaurant_pin remains executable by client roles.';
  end if;

  if has_function_privilege('anon', 'public.is_super_admin()', 'EXECUTE')
     or not has_function_privilege('authenticated', 'public.is_super_admin()', 'EXECUTE') then
    raise exception 'Security migration stopped: is_super_admin() client grants are incorrect.';
  end if;

  if not exists (
    select 1 from pg_proc p
    where p.oid = to_regprocedure('public.get_super_admin_kpis()')
      and p.prosecdef = true
      and coalesce(array_to_string(p.proconfig, ','), '') like '%search_path=public, pg_temp%'
  ) then
    raise exception 'Security migration stopped: get_super_admin_kpis() is not secured.';
  end if;
end;
$verify_admin_search_path$;

-- Public RPC used by the order INSERT policy and storefront subscription status.
create or replace function public.get_public_restaurant_status(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select exists (
    select 1
    from public.subscriptions s
    where s.restaurant_id = p_restaurant_id
      and s.status = 'active'
      and coalesce(
        case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end,
        s.expires_at
      ) > now()
  );
$function$;

-- Remove every existing policy on the protected tables, including unknown extra policies.
-- super_admins_self_read is intentionally retained.
do $drop_existing_policies$
declare
  p record;
begin
  for p in
    select schemaname, tablename, policyname
    from pg_policies
    where schemaname = 'public'
      and tablename = any (array[
        'restaurant_menus','restaurant_orders','restaurant_reviews',
        'restaurant_stats','restaurants','site_issues','subscriptions'
      ])
  loop
    execute format('drop policy if exists %I on %I.%I',
      p.policyname, p.schemaname, p.tablename);
  end loop;
end;
$drop_existing_policies$;

-- Public menu access is read-only. Writes require owner or platform-admin identity.
create policy restaurant_menus_public_select
on public.restaurant_menus for select to anon, authenticated
using (true);

create policy restaurant_menus_owner_insert
on public.restaurant_menus for insert to authenticated
with check (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_menus.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_menus_owner_update
on public.restaurant_menus for update to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_menus.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_menus.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_menus_owner_delete
on public.restaurant_menus for delete to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_menus.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Customers may create pending orders only for restaurants with a valid active/trial subscription.
-- Payload size and order-code format are checked at the database boundary.
create policy restaurant_orders_customer_insert
on public.restaurant_orders for insert to anon, authenticated
with check (
  restaurant_id is not null
  and status = 'pending'
  and order_code ~ '^[A-F0-9]{20}$'
  and order_type in ('delivery', 'pickup', 'dine_in')
  and total is not null and total >= 0
  and length(coalesce(customer_name, '')) <= 120
  and length(coalesce(customer_phone, '')) <= 40
  and length(coalesce(customer_address, '')) <= 500
  and length(coalesce(notes, '')) <= 1000
  and (order_type <> 'delivery' or (
    length(trim(coalesce(customer_name, ''))) between 1 and 120
    and length(trim(coalesce(customer_phone, ''))) between 5 and 40
    and length(trim(coalesce(customer_address, ''))) between 1 and 500
  ))
  and case when jsonb_typeof(items) = 'array'
           then jsonb_array_length(items) between 1 and 100
           else false end
  and not exists (
    select 1 from jsonb_array_elements(items) as entry(item)
    where jsonb_typeof(entry.item) <> 'object'
       or length(trim(coalesce(entry.item ->> 'id', ''))) not between 1 and 100
       or length(trim(coalesce(entry.item ->> 'name', ''))) not between 1 and 200
       or coalesce(entry.item ->> 'qty', '') !~ '^[1-9][0-9]{0,3}
);

create policy restaurant_orders_owner_select
on public.restaurant_orders for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_orders_owner_update
on public.restaurant_orders for update to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_orders_owner_delete
on public.restaurant_orders for delete to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Visitors can submit unapproved 1..5-star reviews and read approved reviews only.
create policy restaurant_reviews_public_insert
on public.restaurant_reviews for insert to anon, authenticated
with check (
  restaurant_id is not null
  and rating between 1 and 5
  and coalesce(is_approved, false) = false
  and length(trim(coalesce(customer_name, ''))) between 1 and 120
  and length(coalesce(customer_phone, '')) <= 40
  and length(trim(coalesce(comment, ''))) between 1 and 2000
);

create policy restaurant_reviews_public_select
on public.restaurant_reviews for select to anon, authenticated
using (is_approved = true);

create policy restaurant_reviews_owner_manage
on public.restaurant_reviews for all to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_reviews.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_reviews.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Statistics are private to the restaurant owner and platform administrators.
create policy restaurant_stats_owner_select
on public.restaurant_stats for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_stats.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_stats_superadmin_all
on public.restaurant_stats for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Restaurant identity is exposed publicly only through a narrow RPC.
create policy restaurants_owner_select
on public.restaurants for select to authenticated
using (owner_id = auth.uid() or public.is_super_admin());

create policy restaurants_owner_update
on public.restaurants for update to authenticated
using (owner_id = auth.uid() or public.is_super_admin())
with check (owner_id = auth.uid() or public.is_super_admin());

create policy restaurants_superadmin_all
on public.restaurants for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Visitors may submit issue reports; only owners/admins can read or manage them.
create policy site_issues_public_insert
on public.site_issues for insert to anon, authenticated
with check (
  restaurant_id is not null
  and coalesce(status, 'open') = 'open'
  and length(trim(coalesce(message, ''))) between 1 and 1000
  and status = 'open'
  and length(coalesce(source, '')) <= 20
  and length(coalesce(issue_type, '')) <= 50
  and length(coalesce(page_url, '')) <= 500
  and length(coalesce(device_info, '')) <= 300
);

create policy site_issues_owner_manage
on public.site_issues for all to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = site_issues.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = site_issues.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Subscription and payment records are private.
create policy subscriptions_owner_select
on public.subscriptions for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = subscriptions.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy subscriptions_superadmin_all
on public.subscriptions for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Indexes for the scoped lookups used by the storefront and dashboards.
create index if not exists restaurants_slug_lookup_idx
  on public.restaurants (slug);
create index if not exists subscriptions_restaurant_lookup_idx
  on public.subscriptions (restaurant_id);
create index if not exists restaurant_orders_restaurant_created_idx
  on public.restaurant_orders (restaurant_id, created_at desc);
create index if not exists restaurant_orders_restaurant_code_created_idx
  on public.restaurant_orders (restaurant_id, order_code, created_at desc);
create index if not exists restaurant_reviews_public_lookup_idx
  on public.restaurant_reviews (restaurant_id, is_approved, created_at desc);
create index if not exists site_issues_restaurant_lookup_idx
  on public.site_issues (restaurant_id, created_at desc);

-- Public restaurant lookup returns only the identity fields required by the menu URL.
create or replace function public.get_public_restaurant(p_slug text)
returns table (id uuid, slug text, name text)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select r.id, r.slug::text, r.name::text
  from public.restaurants r
  where r.slug = p_slug
  limit 1;
$function$;

-- Aggregate popularity without exposing customer/order rows.
create or replace function public.get_public_popular_items(p_restaurant_id uuid)
returns table (item_id text, item_name text, rank_order integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  with expanded as (
    select
      nullif(elements.item ->> 'id', '') as item_id,
      nullif(elements.item ->> 'name', '') as item_name,
      greatest(
        case
          when coalesce(elements.item ->> 'qty', '') ~ '^[0-9]+$'
               and length(elements.item ->> 'qty') <= 6
            then least((elements.item ->> 'qty')::integer, 1000)
          else 1
        end,
        1
      ) as qty
    from public.restaurant_orders o
    cross join lateral jsonb_array_elements(
      case when jsonb_typeof(o.items) = 'array' then o.items else '[]'::jsonb end
    ) as elements(item)
    where o.restaurant_id = p_restaurant_id
      and coalesce(o.status, '') <> 'cancelled'
  ),
  totals as (
    select e.item_id, e.item_name, sum(e.qty) as total_qty
    from expanded e
    where e.item_id is not null or e.item_name is not null
    group by e.item_id, e.item_name
  )
  select t.item_id, t.item_name,
         row_number() over (order by t.total_qty desc, t.item_name asc)::integer as rank_order
  from totals t
  order by t.total_qty desc, t.item_name asc
  limit 100;
$function$;

-- New tracking codes are 20 random hexadecimal characters (80 bits).
-- Legacy sequential codes are deliberately not exposed by this public status RPC.
create or replace function public.get_public_order_status(p_restaurant_id uuid, p_order_code text)
returns table (order_code text, status text, eta_minutes integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select o.order_code::text, o.status::text, o.eta_minutes::integer
  from public.restaurant_orders o
  where p_order_code ~ '^[A-F0-9]{20}$'
    and o.restaurant_id = p_restaurant_id
    and o.order_code::text = p_order_code
  order by o.created_at desc
  limit 1;
$function$;

revoke all on function public.get_public_restaurant(text) from public;
revoke all on function public.get_public_restaurant_status(uuid) from public;
revoke all on function public.get_public_popular_items(uuid) from public;
revoke all on function public.get_public_order_status(uuid, text) from public;

grant execute on function public.get_public_restaurant(text) to anon, authenticated;
grant execute on function public.get_public_restaurant_status(uuid) to anon, authenticated;
grant execute on function public.get_public_popular_items(uuid) to anon, authenticated;
grant execute on function public.get_public_order_status(uuid, text) to anon, authenticated;

commit;

       or coalesce(entry.item ->> 'price', '') !~ '^(0|[1-9][0-9]{0,8})([.][0-9]{1,2})?
);

create policy restaurant_orders_owner_select
on public.restaurant_orders for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_orders_owner_update
on public.restaurant_orders for update to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_orders_owner_delete
on public.restaurant_orders for delete to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Visitors can submit unapproved 1..5-star reviews and read approved reviews only.
create policy restaurant_reviews_public_insert
on public.restaurant_reviews for insert to anon, authenticated
with check (
  restaurant_id is not null
  and rating between 1 and 5
  and coalesce(is_approved, false) = false
);

create policy restaurant_reviews_public_select
on public.restaurant_reviews for select to anon, authenticated
using (is_approved = true);

create policy restaurant_reviews_owner_manage
on public.restaurant_reviews for all to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_reviews.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_reviews.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Statistics are private to the restaurant owner and platform administrators.
create policy restaurant_stats_owner_select
on public.restaurant_stats for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_stats.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_stats_superadmin_all
on public.restaurant_stats for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Restaurant identity is exposed publicly only through a narrow RPC.
create policy restaurants_owner_select
on public.restaurants for select to authenticated
using (owner_id = auth.uid() or public.is_super_admin());

create policy restaurants_owner_update
on public.restaurants for update to authenticated
using (owner_id = auth.uid() or public.is_super_admin())
with check (owner_id = auth.uid() or public.is_super_admin());

create policy restaurants_superadmin_all
on public.restaurants for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Visitors may submit issue reports; only owners/admins can read or manage them.
create policy site_issues_public_insert
on public.site_issues for insert to anon, authenticated
with check (
  restaurant_id is not null
  and coalesce(status, 'open') = 'open'
  and length(trim(coalesce(message, ''))) between 1 and 1000
);

create policy site_issues_owner_manage
on public.site_issues for all to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = site_issues.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = site_issues.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Subscription and payment records are private.
create policy subscriptions_owner_select
on public.subscriptions for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = subscriptions.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy subscriptions_superadmin_all
on public.subscriptions for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Indexes for the scoped lookups used by the storefront and dashboards.
create index if not exists restaurants_slug_lookup_idx
  on public.restaurants (slug);
create index if not exists subscriptions_restaurant_lookup_idx
  on public.subscriptions (restaurant_id);
create index if not exists restaurant_orders_restaurant_created_idx
  on public.restaurant_orders (restaurant_id, created_at desc);
create index if not exists restaurant_orders_restaurant_code_created_idx
  on public.restaurant_orders (restaurant_id, order_code, created_at desc);
create index if not exists restaurant_reviews_public_lookup_idx
  on public.restaurant_reviews (restaurant_id, is_approved, created_at desc);
create index if not exists site_issues_restaurant_lookup_idx
  on public.site_issues (restaurant_id, created_at desc);

-- Public restaurant lookup returns only the identity fields required by the menu URL.
create or replace function public.get_public_restaurant(p_slug text)
returns table (id uuid, slug text, name text)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select r.id, r.slug::text, r.name::text
  from public.restaurants r
  where r.slug = p_slug
  limit 1;
$function$;

-- Aggregate popularity without exposing customer/order rows.
create or replace function public.get_public_popular_items(p_restaurant_id uuid)
returns table (item_id text, item_name text, rank_order integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  with expanded as (
    select
      nullif(elements.item ->> 'id', '') as item_id,
      nullif(elements.item ->> 'name', '') as item_name,
      greatest(
        case
          when coalesce(elements.item ->> 'qty', '') ~ '^[0-9]+$'
               and length(elements.item ->> 'qty') <= 6
            then least((elements.item ->> 'qty')::integer, 1000)
          else 1
        end,
        1
      ) as qty
    from public.restaurant_orders o
    cross join lateral jsonb_array_elements(
      case when jsonb_typeof(o.items) = 'array' then o.items else '[]'::jsonb end
    ) as elements(item)
    where o.restaurant_id = p_restaurant_id
      and coalesce(o.status, '') <> 'cancelled'
  ),
  totals as (
    select e.item_id, e.item_name, sum(e.qty) as total_qty
    from expanded e
    where e.item_id is not null or e.item_name is not null
    group by e.item_id, e.item_name
  )
  select t.item_id, t.item_name,
         row_number() over (order by t.total_qty desc, t.item_name asc)::integer as rank_order
  from totals t
  order by t.total_qty desc, t.item_name asc
  limit 100;
$function$;

-- New tracking codes are 20 random hexadecimal characters (80 bits).
-- Legacy sequential codes are deliberately not exposed by this public status RPC.
create or replace function public.get_public_order_status(p_restaurant_id uuid, p_order_code text)
returns table (order_code text, status text, eta_minutes integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select o.order_code::text, o.status::text, o.eta_minutes::integer
  from public.restaurant_orders o
  where p_order_code ~ '^[A-F0-9]{20}$'
    and o.restaurant_id = p_restaurant_id
    and o.order_code::text = p_order_code
  order by o.created_at desc
  limit 1;
$function$;

revoke all on function public.get_public_restaurant(text) from public;
revoke all on function public.get_public_restaurant_status(uuid) from public;
revoke all on function public.get_public_popular_items(uuid) from public;
revoke all on function public.get_public_order_status(uuid, text) from public;

grant execute on function public.get_public_restaurant(text) to anon, authenticated;
grant execute on function public.get_public_restaurant_status(uuid) to anon, authenticated;
grant execute on function public.get_public_popular_items(uuid) to anon, authenticated;
grant execute on function public.get_public_order_status(uuid, text) to anon, authenticated;

commit;

       or (entry.item ? 'variant' and jsonb_typeof(entry.item -> 'variant') not in ('string', 'null'))
       or length(coalesce(entry.item ->> 'variant', '')) > 100
  )
  and public.get_public_restaurant_status(restaurant_id)
);

create policy restaurant_orders_owner_select
on public.restaurant_orders for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_orders_owner_update
on public.restaurant_orders for update to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_orders_owner_delete
on public.restaurant_orders for delete to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_orders.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Visitors can submit unapproved 1..5-star reviews and read approved reviews only.
create policy restaurant_reviews_public_insert
on public.restaurant_reviews for insert to anon, authenticated
with check (
  restaurant_id is not null
  and rating between 1 and 5
  and coalesce(is_approved, false) = false
);

create policy restaurant_reviews_public_select
on public.restaurant_reviews for select to anon, authenticated
using (is_approved = true);

create policy restaurant_reviews_owner_manage
on public.restaurant_reviews for all to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_reviews.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_reviews.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Statistics are private to the restaurant owner and platform administrators.
create policy restaurant_stats_owner_select
on public.restaurant_stats for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = restaurant_stats.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy restaurant_stats_superadmin_all
on public.restaurant_stats for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Restaurant identity is exposed publicly only through a narrow RPC.
create policy restaurants_owner_select
on public.restaurants for select to authenticated
using (owner_id = auth.uid() or public.is_super_admin());

create policy restaurants_owner_update
on public.restaurants for update to authenticated
using (owner_id = auth.uid() or public.is_super_admin())
with check (owner_id = auth.uid() or public.is_super_admin());

create policy restaurants_superadmin_all
on public.restaurants for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Visitors may submit issue reports; only owners/admins can read or manage them.
create policy site_issues_public_insert
on public.site_issues for insert to anon, authenticated
with check (
  restaurant_id is not null
  and coalesce(status, 'open') = 'open'
  and length(trim(coalesce(message, ''))) between 1 and 1000
);

create policy site_issues_owner_manage
on public.site_issues for all to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = site_issues.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r
          where r.id = site_issues.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

-- Subscription and payment records are private.
create policy subscriptions_owner_select
on public.subscriptions for select to authenticated
using (
  exists (select 1 from public.restaurants r
          where r.id = subscriptions.restaurant_id and r.owner_id = auth.uid())
  or public.is_super_admin()
);

create policy subscriptions_superadmin_all
on public.subscriptions for all to authenticated
using (public.is_super_admin())
with check (public.is_super_admin());

-- Indexes for the scoped lookups used by the storefront and dashboards.
create index if not exists restaurants_slug_lookup_idx
  on public.restaurants (slug);
create index if not exists subscriptions_restaurant_lookup_idx
  on public.subscriptions (restaurant_id);
create index if not exists restaurant_orders_restaurant_created_idx
  on public.restaurant_orders (restaurant_id, created_at desc);
create index if not exists restaurant_orders_restaurant_code_created_idx
  on public.restaurant_orders (restaurant_id, order_code, created_at desc);
create index if not exists restaurant_reviews_public_lookup_idx
  on public.restaurant_reviews (restaurant_id, is_approved, created_at desc);
create index if not exists site_issues_restaurant_lookup_idx
  on public.site_issues (restaurant_id, created_at desc);

-- Public restaurant lookup returns only the identity fields required by the menu URL.
create or replace function public.get_public_restaurant(p_slug text)
returns table (id uuid, slug text, name text)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select r.id, r.slug::text, r.name::text
  from public.restaurants r
  where r.slug = p_slug
  limit 1;
$function$;

-- Aggregate popularity without exposing customer/order rows.
create or replace function public.get_public_popular_items(p_restaurant_id uuid)
returns table (item_id text, item_name text, rank_order integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  with expanded as (
    select
      nullif(elements.item ->> 'id', '') as item_id,
      nullif(elements.item ->> 'name', '') as item_name,
      greatest(
        case
          when coalesce(elements.item ->> 'qty', '') ~ '^[0-9]+$'
               and length(elements.item ->> 'qty') <= 6
            then least((elements.item ->> 'qty')::integer, 1000)
          else 1
        end,
        1
      ) as qty
    from public.restaurant_orders o
    cross join lateral jsonb_array_elements(
      case when jsonb_typeof(o.items) = 'array' then o.items else '[]'::jsonb end
    ) as elements(item)
    where o.restaurant_id = p_restaurant_id
      and coalesce(o.status, '') <> 'cancelled'
  ),
  totals as (
    select e.item_id, e.item_name, sum(e.qty) as total_qty
    from expanded e
    where e.item_id is not null or e.item_name is not null
    group by e.item_id, e.item_name
  )
  select t.item_id, t.item_name,
         row_number() over (order by t.total_qty desc, t.item_name asc)::integer as rank_order
  from totals t
  order by t.total_qty desc, t.item_name asc
  limit 100;
$function$;

-- New tracking codes are 20 random hexadecimal characters (80 bits).
-- Legacy sequential codes are deliberately not exposed by this public status RPC.
create or replace function public.get_public_order_status(p_restaurant_id uuid, p_order_code text)
returns table (order_code text, status text, eta_minutes integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select o.order_code::text, o.status::text, o.eta_minutes::integer
  from public.restaurant_orders o
  where p_order_code ~ '^[A-F0-9]{20}$'
    and o.restaurant_id = p_restaurant_id
    and o.order_code::text = p_order_code
  order by o.created_at desc
  limit 1;
$function$;

revoke all on function public.get_public_restaurant(text) from public;
revoke all on function public.get_public_restaurant_status(uuid) from public;
revoke all on function public.get_public_popular_items(uuid) from public;
revoke all on function public.get_public_order_status(uuid, text) from public;

grant execute on function public.get_public_restaurant(text) to anon, authenticated;
grant execute on function public.get_public_restaurant_status(uuid) to anon, authenticated;
grant execute on function public.get_public_popular_items(uuid) to anon, authenticated;
grant execute on function public.get_public_order_status(uuid, text) to anon, authenticated;

commit;
