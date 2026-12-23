-- Separate unique daily visits from menu views.
-- Safe to apply once with the normal Supabase migration process after QA approval.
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

revoke all on function public.record_public_visit(uuid) from public;
revoke all on function public.record_public_menu_view(uuid) from public;
grant execute on function public.record_public_visit(uuid) to anon, authenticated;
grant execute on function public.record_public_menu_view(uuid) to anon, authenticated;

-- Disable the legacy replacement RPC overload. The current storefront calls
-- the extended overload that validates coupons and delivery zones; keeping
-- the older public overload executable would bypass those checks.
revoke all on function public.replace_public_order(uuid, text, text, text, text, text, jsonb, numeric, text)
  from public, anon, authenticated;
