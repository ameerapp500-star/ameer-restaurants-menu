begin;

create or replace function public.record_public_visit(p_restaurant_id uuid)
returns boolean
language plpgsql
security definer
set search_path = public, pg_temp
as $function$
begin
  if p_restaurant_id is null or not public.get_public_restaurant_status(p_restaurant_id) then
    return false;
  end if;

  insert into public.restaurant_stats (restaurant_id, visits_count, orders_count, updated_at)
  values (p_restaurant_id, 1, 0, now())
  on conflict (restaurant_id) do update
    set visits_count = public.restaurant_stats.visits_count + 1,
        updated_at = now();

  return true;
end;
$function$;

create or replace function public.sync_restaurant_order_count()
returns trigger
language plpgsql
security definer
set search_path = public, pg_temp
as $function$
begin
  if tg_op = 'INSERT' then
    insert into public.restaurant_stats (restaurant_id, visits_count, orders_count, updated_at)
    values (new.restaurant_id, 0, 1, now())
    on conflict (restaurant_id) do update
      set orders_count = public.restaurant_stats.orders_count + 1,
          updated_at = now();
    return new;
  elsif tg_op = 'DELETE' then
    update public.restaurant_stats
       set orders_count = greatest(0, orders_count - 1),
           updated_at = now()
     where restaurant_id = old.restaurant_id;
    return old;
  end if;
  return null;
end;
$function$;

drop trigger if exists restaurant_orders_stats_after_insert on public.restaurant_orders;
create trigger restaurant_orders_stats_after_insert
after insert on public.restaurant_orders
for each row execute function public.sync_restaurant_order_count();

drop trigger if exists restaurant_orders_stats_after_delete on public.restaurant_orders;
create trigger restaurant_orders_stats_after_delete
after delete on public.restaurant_orders
for each row execute function public.sync_restaurant_order_count();

grant execute on function public.record_public_visit(uuid) to anon, authenticated;

commit;
