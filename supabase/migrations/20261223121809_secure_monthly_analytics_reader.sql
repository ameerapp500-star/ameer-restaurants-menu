-- Expose monthly analytics only through a super-admin-checked RPC.
create or replace function public.get_super_admin_monthly_analytics(
  p_month date default date_trunc('month', now())::date
)
returns table (
  restaurant_id uuid,
  visits_count bigint,
  menu_views_count bigint
)
language plpgsql
security definer
set search_path = public, pg_temp
as $function$
begin
  if not public.is_super_admin() then
    raise exception 'not authorized';
  end if;

  return query
    select a.restaurant_id, a.visits_count, a.menu_views_count
    from public.restaurant_monthly_analytics a
    where a.month_start = date_trunc('month', p_month)::date
    order by a.restaurant_id;
end;
$function$;

revoke all on function public.get_super_admin_monthly_analytics(date) from public, anon;
grant execute on function public.get_super_admin_monthly_analytics(date) to authenticated;
