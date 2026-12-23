
create or replace function private.is_public_active_branch(p_restaurant_id uuid,p_branch_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public
as $$
 select exists(select 1 from public.restaurant_branches b where b.id=p_branch_id and b.restaurant_id=p_restaurant_id and b.is_active)
 and public.get_public_restaurant_status(p_restaurant_id);
$$;
revoke all on function private.is_public_active_branch(uuid,uuid) from public;
grant execute on function private.is_public_active_branch(uuid,uuid) to anon,authenticated;

drop policy if exists restaurant_orders_customer_insert on public.restaurant_orders;
create policy restaurant_orders_customer_insert on public.restaurant_orders for insert to anon,authenticated with check(
 status='pending' and order_code ~ '^[A-F0-9]{20}$'
 and order_type=any(array['delivery','pickup','dine_in']) and total>=0
 and length(coalesce(customer_name,''))<=120 and length(coalesce(customer_phone,''))<=40
 and length(coalesce(customer_address,''))<=500 and length(coalesce(notes,''))<=1000
 and jsonb_typeof(items)='array' and jsonb_array_length(items) between 1 and 100
 and (order_type<>'delivery' or (
  length(trim(coalesce(customer_name,''))) between 1 and 120
  and length(trim(coalesce(customer_phone,''))) between 5 and 40
  and length(trim(coalesce(customer_address,''))) between 1 and 500
 ))
 and (branch_id is null or private.is_public_active_branch(restaurant_id,branch_id))
 and public.get_public_restaurant_status(restaurant_id)
 and private.validate_public_order(restaurant_id,items,total,order_type)
);

