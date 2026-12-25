-- Enforce public visit and menu-view deduplication inside PostgreSQL.
-- Browser storage is only an optimization; the unique indexes are authoritative.
begin;

create table if not exists private.public_analytics_dedup (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  visitor_id uuid not null,
  event_type text not null check (event_type in ('visit', 'menu_view')),
  visit_date date,
  session_id uuid,
  created_at timestamptz not null default pg_catalog.now(),
  constraint public_analytics_dedup_event_shape_check check (
    (event_type = 'visit' and visit_date is not null and session_id is null)
    or
    (event_type = 'menu_view' and visit_date is null and session_id is not null)
  )
);

create unique index if not exists public_analytics_dedup_daily_visit_uidx
  on private.public_analytics_dedup (restaurant_id, visitor_id, visit_date)
  where event_type = 'visit';

create unique index if not exists public_analytics_dedup_session_view_uidx
  on private.public_analytics_dedup (restaurant_id, visitor_id, session_id)
  where event_type = 'menu_view';

create index if not exists public_analytics_dedup_created_at_idx
  on private.public_analytics_dedup (created_at);

alter table private.public_analytics_dedup enable row level security;
revoke all on table private.public_analytics_dedup from public, anon, authenticated;

create or replace function public.record_public_visit(
  p_restaurant_id uuid,
  p_visitor_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_month date := pg_catalog.date_trunc('month', pg_catalog.now())::date;
  v_recorded boolean;
begin
  if p_restaurant_id is null
     or p_visitor_id is null
     or not public.get_public_restaurant_status(p_restaurant_id) then
    return false;
  end if;

  insert into private.public_analytics_dedup
    (restaurant_id, visitor_id, event_type, visit_date)
  values
    (p_restaurant_id, p_visitor_id, 'visit', pg_catalog.current_date)
  on conflict (restaurant_id, visitor_id, visit_date)
    where event_type = 'visit'
    do nothing
  returning true into v_recorded;

  if v_recorded is distinct from true then
    return false;
  end if;

  insert into public.restaurant_stats
    (restaurant_id, visits_count, orders_count, updated_at)
  values
    (p_restaurant_id, 1, 0, pg_catalog.now())
  on conflict (restaurant_id) do update
    set visits_count = public.restaurant_stats.visits_count + 1,
        updated_at = pg_catalog.now();

  insert into public.restaurant_monthly_analytics
    (restaurant_id, month_start, visits_count, menu_views_count, updated_at)
  values
    (p_restaurant_id, v_month, 1, 0, pg_catalog.now())
  on conflict (restaurant_id, month_start) do update
    set visits_count = public.restaurant_monthly_analytics.visits_count + 1,
        updated_at = pg_catalog.now();

  return true;
end;
$function$;

create or replace function public.record_public_menu_view(
  p_restaurant_id uuid,
  p_visitor_id uuid,
  p_session_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_month date := pg_catalog.date_trunc('month', pg_catalog.now())::date;
  v_recorded boolean;
begin
  if p_restaurant_id is null
     or p_visitor_id is null
     or p_session_id is null
     or not public.get_public_restaurant_status(p_restaurant_id) then
    return false;
  end if;

  insert into private.public_analytics_dedup
    (restaurant_id, visitor_id, event_type, session_id)
  values
    (p_restaurant_id, p_visitor_id, 'menu_view', p_session_id)
  on conflict (restaurant_id, visitor_id, session_id)
    where event_type = 'menu_view'
    do nothing
  returning true into v_recorded;

  if v_recorded is distinct from true then
    return false;
  end if;

  insert into public.restaurant_monthly_analytics
    (restaurant_id, month_start, visits_count, menu_views_count, updated_at)
  values
    (p_restaurant_id, v_month, 0, 1, pg_catalog.now())
  on conflict (restaurant_id, month_start) do update
    set menu_views_count = public.restaurant_monthly_analytics.menu_views_count + 1,
        updated_at = pg_catalog.now();

  return true;
end;
$function$;

-- Disable the old one-argument RPCs so callers cannot bypass the new identity checks.
revoke all on function public.record_public_visit(uuid) from public, anon, authenticated;
revoke all on function public.record_public_menu_view(uuid) from public, anon, authenticated;

revoke all on function public.record_public_visit(uuid, uuid) from public, anon, authenticated;
revoke all on function public.record_public_menu_view(uuid, uuid, uuid) from public, anon, authenticated;
grant execute on function public.record_public_visit(uuid, uuid) to anon, authenticated;
grant execute on function public.record_public_menu_view(uuid, uuid, uuid) to anon, authenticated;

comment on table private.public_analytics_dedup is
  'Private idempotency keys for public daily visits and per-session menu views. Never exposed through the Data API.';

commit;
