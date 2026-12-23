
create table if not exists public.restaurant_monthly_analytics (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  month_start date not null,
  visits_count bigint not null default 0 check (visits_count >= 0),
  menu_views_count bigint not null default 0 check (menu_views_count >= 0),
  updated_at timestamptz not null default now(),
  primary key (restaurant_id, month_start)
);

alter table public.restaurant_monthly_analytics enable row level security;
revoke all on public.restaurant_monthly_analytics from anon, authenticated;
grant select on public.restaurant_monthly_analytics to authenticated;
drop policy if exists "super admins read monthly analytics" on public.restaurant_monthly_analytics;
create policy "super admins read monthly analytics"
on public.restaurant_monthly_analytics
for select to authenticated
using (public.is_super_admin());

create or replace function public.record_public_visit(p_restaurant_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $function$
declare
  v_month date := date_trunc('month', now())::date;
begin
  if p_restaurant_id is null or not public.get_public_restaurant_status(p_restaurant_id) then
    return false;
  end if;

  insert into public.restaurant_stats (restaurant_id, visits_count, orders_count, updated_at)
  values (p_restaurant_id, 1, 0, now())
  on conflict (restaurant_id) do update
    set visits_count = public.restaurant_stats.visits_count + 1,
        updated_at = now();

  insert into public.restaurant_monthly_analytics
    (restaurant_id, month_start, visits_count, menu_views_count, updated_at)
  values (p_restaurant_id, v_month, 1, 0, now())
  on conflict (restaurant_id, month_start) do update
    set visits_count = public.restaurant_monthly_analytics.visits_count + 1,
        updated_at = now();

  return true;
end;
$function$;

create or replace function public.record_public_menu_view(p_restaurant_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $function$
declare
  v_month date := date_trunc('month', now())::date;
begin
  if p_restaurant_id is null or not public.get_public_restaurant_status(p_restaurant_id) then
    return false;
  end if;

  insert into public.restaurant_monthly_analytics
    (restaurant_id, month_start, visits_count, menu_views_count, updated_at)
  values (p_restaurant_id, v_month, 0, 1, now())
  on conflict (restaurant_id, month_start) do update
    set menu_views_count = public.restaurant_monthly_analytics.menu_views_count + 1,
        updated_at = now();

  return true;
end;
$function$;

revoke all on function public.record_public_menu_view(uuid) from public;
grant execute on function public.record_public_menu_view(uuid) to anon, authenticated;
revoke all on function public.record_public_visit(uuid) from public;
grant execute on function public.record_public_visit(uuid) to anon, authenticated;

