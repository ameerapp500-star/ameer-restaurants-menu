create or replace function public.get_public_loyalty_settings(p_restaurant_id uuid)
returns table(is_enabled boolean,points_per_1000 integer)
language sql stable security definer
set search_path=pg_catalog,public,pg_temp
as $function$
  select s.is_enabled,s.points_per_1000
  from public.restaurant_loyalty_settings s
  where s.restaurant_id=p_restaurant_id and s.is_enabled
    and public.get_public_restaurant_status(p_restaurant_id)
  limit 1;
$function$;
revoke all on function public.get_public_loyalty_settings(uuid) from public;
grant execute on function public.get_public_loyalty_settings(uuid) to anon,authenticated;
