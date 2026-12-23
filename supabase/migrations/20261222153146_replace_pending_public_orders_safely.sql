begin;

create or replace function public.replace_public_order(
  p_restaurant_id uuid,
  p_order_code text,
  p_customer_name text,
  p_customer_phone text,
  p_customer_address text,
  p_order_type text,
  p_items jsonb,
  p_total numeric,
  p_notes text default null
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, private, pg_temp
as $function$
declare
  v_order_id uuid;
  v_rows integer;
begin
  if p_restaurant_id is null
     or coalesce(p_order_code,'') !~ '^[A-F0-9]{20}$'
     or p_order_type not in ('delivery','pickup','dine_in')
     or length(coalesce(p_customer_name,'')) > 120
     or length(coalesce(p_customer_phone,'')) > 40
     or length(coalesce(p_customer_address,'')) > 500
     or length(coalesce(p_notes,'')) > 1000 then
    return false;
  end if;

  if p_order_type = 'delivery'
     and (
       length(trim(coalesce(p_customer_name,''))) not between 1 and 120
       or length(trim(coalesce(p_customer_phone,''))) not between 5 and 40
       or length(trim(coalesce(p_customer_address,''))) not between 1 and 500
     ) then
    return false;
  end if;

  if not public.get_public_restaurant_status(p_restaurant_id)
     or not private.validate_public_order(p_restaurant_id,p_items,p_total,p_order_type) then
    return false;
  end if;

  select o.id into v_order_id
  from public.restaurant_orders o
  where o.restaurant_id = p_restaurant_id
    and o.order_code = p_order_code
    and o.status = 'pending'
  order by o.created_at desc
  limit 1
  for update;

  if v_order_id is null then
    return false;
  end if;

  update public.restaurant_orders
  set customer_name = nullif(trim(coalesce(p_customer_name,'')),''),
      customer_phone = nullif(trim(coalesce(p_customer_phone,'')),''),
      customer_address = nullif(trim(coalesce(p_customer_address,'')),''),
      order_type = p_order_type,
      items = p_items,
      total = p_total,
      notes = nullif(trim(coalesce(p_notes,'')),''),
      status = 'pending',
      eta_minutes = null,
      is_replacement = true,
      updated_at = now()
  where id = v_order_id and status = 'pending';

  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$function$;

revoke all on function public.replace_public_order(uuid,text,text,text,text,text,jsonb,numeric,text) from public, authenticated;
grant execute on function public.replace_public_order(uuid,text,text,text,text,text,jsonb,numeric,text) to anon;

commit;
