create or replace function private.reverse_deleted_order_loyalty_points()
returns trigger language plpgsql security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare v_points integer:=0;v_phone text;v_ledger_id uuid;
begin
  if old.status='completed' then
    select points_delta,customer_phone into v_points,v_phone
    from public.restaurant_loyalty_ledger
    where order_id=old.id and event_type='earn';
    if coalesce(v_points,0)>0 then
      insert into public.restaurant_loyalty_ledger(restaurant_id,order_id,customer_phone,event_type,points_delta,description)
      values(old.restaurant_id,old.id,v_phone,'reverse',-v_points,'عكس نقاط طلب محذوف')
      on conflict(order_id,event_type) do nothing
      returning id into v_ledger_id;
      if v_ledger_id is not null then
        update public.restaurant_loyalty_accounts
        set points_balance=greatest(0,points_balance-v_points),updated_at=now()
        where restaurant_id=old.restaurant_id and customer_phone=v_phone;
      end if;
    end if;
  end if;
  return old;
end;
$function$;
drop trigger if exists restaurant_orders_loyalty_reverse_before_delete on public.restaurant_orders;
create trigger restaurant_orders_loyalty_reverse_before_delete
before delete on public.restaurant_orders
for each row execute function private.reverse_deleted_order_loyalty_points();
revoke all on function private.reverse_deleted_order_loyalty_points() from public,anon,authenticated;
