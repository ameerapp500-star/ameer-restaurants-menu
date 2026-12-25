-- Count a menu view once per stable visitor per restaurant per day,
-- regardless of tabs, browser sessions, or repeated entries.
begin;

-- Consolidate historical per-session rows to one row per visitor/day first.
with ranked as (
  select ctid,
         row_number() over (
           partition by restaurant_id, visitor_id, created_at::date
           order by created_at, ctid
         ) as rn
  from private.public_analytics_dedup
  where event_type = 'menu_view'
)
delete from private.public_analytics_dedup d
using ranked r
where d.ctid = r.ctid
  and r.rn > 1;

update private.public_analytics_dedup
set visit_date = created_at::date,
    session_id = null
where event_type = 'menu_view';

alter table private.public_analytics_dedup
  drop constraint if exists public_analytics_dedup_event_shape_check;

alter table private.public_analytics_dedup
  add constraint public_analytics_dedup_event_shape_check check (
    (event_type = 'visit' and visit_date is not null and session_id is null)
    or
    (event_type = 'menu_view' and visit_date is not null and session_id is null)
  );

drop index if exists private.public_analytics_dedup_session_view_uidx;

create unique index if not exists public_analytics_dedup_daily_menu_view_uidx
  on private.public_analytics_dedup (restaurant_id, visitor_id, visit_date)
  where event_type = 'menu_view';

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
    (restaurant_id, visitor_id, event_type, visit_date)
  values
    (p_restaurant_id, p_visitor_id, 'menu_view', current_date)
  on conflict (restaurant_id, visitor_id, visit_date)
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

comment on table private.public_analytics_dedup is
  'Private idempotency keys for public daily visits and once-per-day menu views per stable visitor.';

commit;
