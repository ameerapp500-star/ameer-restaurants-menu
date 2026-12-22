-- Security hardening for AMEER Restaurants Menu
-- Review this migration before applying it to Supabase. It is intentionally NOT auto-executed.
-- Assumptions verified from the current client: restaurants.id is UUID; subscriptions,
-- restaurant_menus, restaurant_orders, restaurant_reviews, restaurant_stats and site_issues
-- carry restaurant_id; restaurants.owner_id references auth.users.id.
begin;

-- Remove permissive/duplicate policies that currently grant public writes or reads.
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

-- Make this migration safe to re-run after a partial/manual attempt.
drop policy if exists restaurant_menus_public_select on public.restaurant_menus;
drop policy if exists restaurant_reviews_owner_manage on public.restaurant_reviews;
drop policy if exists restaurant_reviews_public_insert on public.restaurant_reviews;
drop policy if exists restaurant_reviews_public_select on public.restaurant_reviews;
drop policy if exists restaurant_stats_owner_select on public.restaurant_stats;
drop policy if exists restaurant_stats_superadmin_all on public.restaurant_stats;
drop policy if exists restaurants_owner_select on public.restaurants;
drop policy if exists restaurants_superadmin_all on public.restaurants;
drop policy if exists site_issues_public_insert on public.site_issues;
drop policy if exists site_issues_owner_manage on public.site_issues;
drop policy if exists subscriptions_superadmin_all on public.subscriptions;

-- Remove any prior version of the safe public popularity RPC before recreating it.

-- Public menu data remains readable. Only the restaurant owner or platform admin can write.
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

-- Orders: customers may create pending orders; only owner/admin can read or manage them.
create policy restaurant_orders_customer_insert
on public.restaurant_orders for insert to anon, authenticated
with check (restaurant_id is not null and status = 'pending');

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

-- Reviews: public can submit only unapproved 1..5 star reviews and read approved reviews.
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

-- Public restaurant lookup is moved to a narrow SECURITY DEFINER RPC below.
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

-- Reports can be submitted publicly, but only owners/admins can read or manage them.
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

-- Subscription/payment details are private.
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

-- Narrow public read APIs: no owner IDs, payment details, customer details or full order rows.
create or replace function public.get_public_restaurant(p_slug text)
returns table (id uuid, slug text, name text)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select r.id, r.slug, r.name
  from public.restaurants r
  where r.slug = p_slug
  limit 1;
$$;

create or replace function public.get_public_restaurant_status(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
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
$$;


create or replace function public.get_public_popular_items(p_restaurant_id uuid)
returns table (item_id text, item_name text, rank_order integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $
  with expanded as (
    select
      nullif(item ->> 'id', '') as item_id,
      nullif(item ->> 'name', '') as item_name,
      greatest(
        case
          when coalesce(item ->> 'qty', '') ~ '^[0-9]+(p_restaurant_id uuid, p_order_code text)
returns table (order_code text, status text, eta_minutes integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select o.order_code::text, o.status::text, o.eta_minutes::integer
  from public.restaurant_orders o
  where o.restaurant_id = p_restaurant_id
    and o.order_code::text = p_order_code
  order by o.created_at desc
  limit 1;
$$;

revoke all on function public.get_public_restaurant(text) from public;
revoke all on function public.get_public_restaurant_status(uuid) from public;
revoke all on function public.get_public_popular_items(uuid) from public;
revoke all on function public.get_public_order_status(uuid, text) from public;
grant execute on function public.get_public_restaurant(text) to anon, authenticated;
grant execute on function public.get_public_restaurant_status(uuid) to anon, authenticated;
grant execute on function public.get_public_popular_items(uuid) to anon, authenticated;
grant execute on function public.get_public_order_status(uuid, text) to anon, authenticated;

commit;

            then (item ->> 'qty')::integer
          else 1
        end,
        1
      ) as qty
    from public.restaurant_orders o
    cross join lateral jsonb_array_elements(
      case when jsonb_typeof(o.items) = 'array' then o.items else '[]'::jsonb end
    ) as item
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
$;

create or replace function public.get_public_order_status(p_restaurant_id uuid, p_order_code text)
returns table (order_code text, status text, eta_minutes integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select o.order_code::text, o.status::text, o.eta_minutes::integer
  from public.restaurant_orders o
  where o.restaurant_id = p_restaurant_id
    and o.order_code::text = p_order_code
  order by o.created_at desc
  limit 1;
$$;

revoke all on function public.get_public_restaurant(text) from public;
revoke all on function public.get_public_restaurant_status(uuid) from public;
revoke all on function public.get_public_order_status(uuid, text) from public;
grant execute on function public.get_public_restaurant(text) to anon, authenticated;
grant execute on function public.get_public_restaurant_status(uuid) to anon, authenticated;
grant execute on function public.get_public_order_status(uuid, text) to anon, authenticated;

commit;
