-- AMEER Restaurants Menu: public RLS hardening
-- REVIEWED DRAFT ONLY. Do not run on production until tested on a staging project.
-- This migration is transactional and aborts before policy changes if required schema is missing.

begin;

do $preflight$
declare
  missing_columns text;
  order_code_max_length integer;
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
    ('restaurant_reviews','restaurant_id'),('restaurant_reviews','rating'),('restaurant_reviews','is_approved'),('restaurant_reviews','created_at'),
    ('restaurant_stats','restaurant_id'),
    ('site_issues','restaurant_id'),('site_issues','message'),('site_issues','status'),('site_issues','created_at'),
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
      where table_schema='public' and table_name='restaurants' and column_name='id') <> 'uuid' then
    raise exception 'Security migration stopped: restaurants.id must be UUID.';
  end if;

  if (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurant_orders' and column_name='items') <> 'jsonb' then
    raise exception 'Security migration stopped: restaurant_orders.items must be JSONB.';
  end if;

  if (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurant_orders' and column_name='order_code')
      not in ('text','character varying','character') then
    raise exception 'Security migration stopped: restaurant_orders.order_code must be a text column for secure tracking codes.';
  end if;

  select character_maximum_length into order_code_max_length
  from information_schema.columns
  where table_schema='public' and table_name='restaurant_orders' and column_name='order_code';

  if order_code_max_length is not null and order_code_max_length < 20 then
    raise exception 'Security migration stopped: restaurant_orders.order_code must allow at least 20 characters.';
  end if;

  if to_regprocedure('public.is_super_admin()') is null then
    raise exception 'Security migration stopped: public.is_super_admin() is missing.';
  end if;

  if (select data_type from information_schema.columns
      where table_schema='public' and table_name='restaurants' and column_name='owner_id') <> 'uuid'
     or (select data_type from information_schema.columns
      where table_schema='public' and table_name='super_admins' and column_name='user_id') <> 'uuid' then
    raise exception 'Security migration stopped: restaurants.owner_id and super_admins.user_id must be UUID.';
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

  if (select p.prorettype from pg_proc p
      where p.oid = to_regprocedure('public.is_super_admin()')) <> 'boolean'::regtype then
    raise exception 'Security migration stopped: public.is_super_admin() must return boolean.';
  end if;

  if not exists (
    select 1 from pg_proc p
    where p.oid = to_regprocedure('public.is_super_admin()')
      and p.prosecdef = true
      and coalesce(array_to_string(p.proconfig, ','), '') ilike '%search_path=public%pg_temp%'
  ) then
    raise exception 'Security migration stopped: is_super_admin() must be SECURITY DEFINER with a locked public search_path; review the function before retrying.';
  end if;
end;
$preflight$;

-- Drop every existing policy on the protected tables, including any policy not present in the supplied inventory.
-- The replacement policies below are the complete intended policy set for these tables.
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

-- Remove every permissive policy identified in the supplied policy inventory.
drop policy if exists restaurant_menus_owner_delete on public.restaurant_menus;
drop policy if exists restaurant_menus_owner_insert on public.restaurant_menus;
drop policy if exists restaurant_menus_owner_update on public.restaurant_menus;

drop policy if exists restaurant_orders_customer_insert on public.restaurant_orders;
drop policy if exists restaurant_orders_owner_delete on public.restaurant_orders;
drop policy if exists restaurant_orders_owner_select on public.restaurant_orders;
drop policy if exists restaurant_orders_owner_update on public.restaurant_orders;

drop policy if exists owner_manage_reviews on public.restaurant_reviews;
drop policy if exists public_insert_reviews on public.restaurant_reviews;
drop policy if exists public_read_approved_reviews on public.restaurant_reviews;
drop policy if exists restaurant_reviews_owner_delete on public.restaurant_reviews;
drop policy if exists restaurant_reviews_owner_update on public.restaurant_reviews;
drop policy if exists restaurant_reviews_public_insert on public.restaurant_reviews;
drop policy if exists restaurant_reviews_public_select on public.restaurant_reviews;
drop policy if exists reviews_public_delete on public.restaurant_reviews;
drop policy if exists reviews_public_insert on public.restaurant_reviews;
drop policy if exists reviews_public_select on public.restaurant_reviews;
drop policy if exists reviews_public_update on public.restaurant_reviews;

drop policy if exists owner_read_own_stats on public.restaurant_stats;
drop policy if exists stats_public_select on public.restaurant_stats;
drop policy if exists stats_super_all on public.restaurant_stats;
drop policy if exists superadmin_all_stats on public.restaurant_stats;
drop policy if exists superadmin_delete_stats on public.restaurant_stats;

drop policy if exists restaurants_owner_update on public.restaurants;
drop policy if exists restaurants_public_select on public.restaurants;

drop policy if exists owner_manage_issues on public.site_issues;
drop policy if exists public_insert_issues on public.site_issues;
drop policy if exists site_issues_anon_insert on public.site_issues;
drop policy if exists site_issues_owner_delete on public.site_issues;
drop policy if exists site_issues_owner_select on public.site_issues;
drop policy if exists site_issues_owner_update on public.site_issues;

drop policy if exists subscriptions_owner_select on public.subscriptions;
drop policy if exists subscriptions_public_select on public.subscriptions;

-- Idempotent cleanup of policies created by this migration.
drop policy if exists restaurant_menus_public_select on public.restaurant_menus;
drop policy if exists restaurant_orders_customer_insert on public.restaurant_orders;
drop policy if exists restaurant_orders_owner_select on public.restaurant_orders;
drop policy if exists restaurant_orders_owner_update on public.restaurant_orders;
drop policy if exists restaurant_orders_owner_delete on public.restaurant_orders;
drop policy if exists restaurant_reviews_public_insert on public.restaurant_reviews;
drop policy if exists restaurant_reviews_public_select on public.restaurant_reviews;
drop policy if exists restaurant_reviews_owner_manage on public.restaurant_reviews;
drop policy if exists restaurant_stats_owner_select on public.restaurant_stats;
drop policy if exists restaurant_stats_superadmin_all on public.restaurant_stats;
drop policy if exists restaurants_owner_select on public.restaurants;
drop policy if exists restaurants_owner_update on public.restaurants;
drop policy if exists restaurants_superadmin_all on public.restaurants;
drop policy if exists site_issues_public_insert on public.site_issues;
drop policy if exists site_issues_owner_manage on public.site_issues;
drop policy if exists subscriptions_owner_select on public.subscriptions;
drop policy if exists subscriptions_superadmin_all on public.subscriptions;

-- Public menu access is read-only.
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

-- Customer order insertion is allowed only for active/trialing restaurants.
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
      and s.status in ('active', 'trialing')
      and coalesce(
        case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end,
        s.expires_at
      ) > now()
  );
$function$;

create policy restaurant_orders_customer_insert
on public.restaurant_orders for insert to anon, authenticated
with check (
  restaurant_id is not null
  and status = 'pending'
  and order_code ~ '^[A-F0-9]{20}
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

-- Reviews: visitors can submit unapproved 1..5-star reviews and read approved reviews only.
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

-- Restaurant identity is exposed through a narrow public RPC, not table-wide SELECT.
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

-- Support the new scoped lookups and owner dashboards as order volume grows.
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

-- Public RPCs return only the fields needed by the storefront.
create or replace function public.get_public_restaurant(p_slug text)
returns table (id uuid, slug text, name text)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select r.id, r.slug, r.name
  from public.restaurants r
  where r.slug = p_slug
  limit 1;
$function$;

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
          when coalesce(elements.item ->> 'qty', '') ~ '^[0-9]+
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
-- Legacy sequential 1..4 digit codes are deliberately not exposed by this public RPC.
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

  and case when jsonb_typeof(items) = 'array'
           then jsonb_array_length(items) between 1 and 100
           else false end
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

-- Reviews: visitors can submit unapproved 1..5-star reviews and read approved reviews only.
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

-- Restaurant identity is exposed through a narrow public RPC, not table-wide SELECT.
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

-- Support the new scoped lookups and owner dashboards as order volume grows.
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

-- Public RPCs return only the fields needed by the storefront.
create or replace function public.get_public_restaurant(p_slug text)
returns table (id uuid, slug text, name text)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select r.id, r.slug, r.name
  from public.restaurants r
  where r.slug = p_slug
  limit 1;
$function$;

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
            then (elements.item ->> 'qty')::integer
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
-- Legacy sequential 1..4 digit codes are deliberately not exposed by this public RPC.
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
-- Legacy sequential 1..4 digit codes are deliberately not exposed by this public RPC.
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

  and case when jsonb_typeof(items) = 'array'
           then jsonb_array_length(items) between 1 and 100
           else false end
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

-- Reviews: visitors can submit unapproved 1..5-star reviews and read approved reviews only.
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

-- Restaurant identity is exposed through a narrow public RPC, not table-wide SELECT.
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

-- Support the new scoped lookups and owner dashboards as order volume grows.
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

-- Public RPCs return only the fields needed by the storefront.
create or replace function public.get_public_restaurant(p_slug text)
returns table (id uuid, slug text, name text)
language sql
stable
security definer
set search_path = public, pg_temp
as $function$
  select r.id, r.slug, r.name
  from public.restaurants r
  where r.slug = p_slug
  limit 1;
$function$;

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
            then (elements.item ->> 'qty')::integer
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
-- Legacy sequential 1..4 digit codes are deliberately not exposed by this public RPC.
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
