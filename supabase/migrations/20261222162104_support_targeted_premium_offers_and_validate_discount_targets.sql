
create or replace function private.enforce_restaurant_resource_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private
as $$
declare v_owner uuid;v_limit integer;v_count integer;v_plan text;
begin
 if tg_table_name='restaurant_branches' then
  select owner_id into v_owner from public.restaurants where id=new.restaurant_id;
  if v_owner is distinct from auth.uid() and not public.is_super_admin() and not(auth.uid() is null and new.slug='main' and tg_op='INSERT') then raise exception 'غير مخول لإدارة الفروع';end if;
  if new.is_active then
   select max_branches into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
   select count(*)::integer into v_count from public.restaurant_branches b where b.restaurant_id=new.restaurant_id and b.is_active and (tg_op<>'UPDATE' or b.id<>new.id);
   if v_count>=v_limit then raise exception 'وصلت حد الفروع في باقتك: الحد %',v_limit;end if;
  end if;
 elsif tg_table_name='restaurant_staff' then
  select owner_id into v_owner from public.restaurants where id=new.restaurant_id;
  if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة الموظفين';end if;
  if new.is_active then
   select max_staff into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
   select count(*)::integer into v_count from public.restaurant_staff s where s.restaurant_id=new.restaurant_id and s.is_active and (tg_op<>'UPDATE' or s.id<>new.id);
   if v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit;end if;
  end if;
 elsif tg_table_name='restaurant_offers' then
  select owner_id into v_owner from public.restaurants where id=new.restaurant_id;
  if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة العروض';end if;
  select plan_type,max_active_offers into v_plan,v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
  if new.is_active then
   if v_limit=0 then raise exception 'العروض متاحة ابتداءً من باقة Pro';end if;
   if v_plan='pro' and new.applies_to<>'all' then raise exception 'العروض المخصصة للأقسام أو الأصناف متاحة في Premium فقط';end if;
   if v_limit is not null then
    select count(*)::integer into v_count from public.restaurant_offers o where o.restaurant_id=new.restaurant_id and o.is_active and (tg_op<>'UPDATE' or o.id<>new.id);
    if v_count>=v_limit then raise exception 'وصلت الحد الأقصى للعروض النشطة: %',v_limit;end if;
   end if;
  end if;
 end if;
 new.updated_at=now();return new;
end;
$$;

create or replace function private.validate_public_order(p_restaurant_id uuid,p_items jsonb,p_total numeric,p_order_type text)
returns boolean language plpgsql security definer set search_path=pg_catalog,public,pg_temp
as $function$
declare
 v_menu jsonb;v_item jsonb;v_menu_item jsonb;v_variant jsonb;v_qty integer;v_price numeric;
 v_base_price numeric;v_candidate numeric;v_best_price numeric;v_expected numeric:=0;v_fee numeric:=0;
 v_variant_label text;v_raw text;v_offer record;
begin
 if p_restaurant_id is null or p_total is null or p_total<0 or p_order_type not in('delivery','pickup','dine_in')
 or jsonb_typeof(p_items)<>'array' or jsonb_array_length(p_items)<1 or jsonb_array_length(p_items)>100 then return false;end if;
 if not public.get_public_restaurant_status(p_restaurant_id) then return false;end if;
 select data into v_menu from public.restaurant_menus where restaurant_id=p_restaurant_id;
 if v_menu is null or jsonb_typeof(v_menu->'items')<>'array' or coalesce((v_menu->'restaurant'->>'orderingEnabled')::boolean,true)=false then return false;end if;
 for v_item in select value from jsonb_array_elements(p_items) loop
  if coalesce(v_item->>'qty','') !~ '^[1-9][0-9]{0,2}$' then return false;end if;
  v_qty:=(v_item->>'qty')::integer;if v_qty>100 then return false;end if;
  select value into v_menu_item from jsonb_array_elements(v_menu->'items') where value->>'id'=v_item->>'id' limit 1;
  if v_menu_item is null or coalesce((v_menu_item->>'available')::boolean,true)=false or coalesce(v_item->>'name','')<>coalesce(v_menu_item->>'name','') then return false;end if;
  v_variant_label:=coalesce(v_item->>'variant','');v_variant:=null;
  if jsonb_typeof(v_menu_item->'variants')='array' and jsonb_array_length(v_menu_item->'variants')>0 then
   select value into v_variant from jsonb_array_elements(v_menu_item->'variants') where value->>'label'=v_variant_label limit 1;
   if v_variant is null then return false;end if;
   v_price:=coalesce(nullif(v_variant->>'price','')::numeric,0);
   if v_price<=0 then v_price:=coalesce(nullif(v_menu_item->>'price','')::numeric,0);end if;
  else
   if v_variant_label<>'' then return false;end if;
   v_price:=coalesce(nullif(v_menu_item->>'price','')::numeric,0);
  end if;
  if v_price<=0 then
   v_raw:=substring(coalesce(v_menu_item->>'name','') from '\\(([0-9][0-9,]*)\\)');
   if v_raw is not null then v_price:=replace(v_raw,',','')::numeric;end if;
  end if;
  v_base_price:=v_price;v_best_price:=v_price;
  for v_offer in select discount_type,discount_value from public.restaurant_offers
   where restaurant_id=p_restaurant_id and is_active
    and (starts_at is null or starts_at<=now()) and (ends_at is null or ends_at>now())
    and (applies_to='all'
      or (applies_to='category' and target_ids @> array[coalesce(v_menu_item->>'categoryId','')])
      or (applies_to='items' and target_ids @> array[coalesce(v_menu_item->>'id','')]))
  loop
   if v_offer.discount_type='percent' then v_candidate:=v_base_price*(1-v_offer.discount_value/100);
   else v_candidate:=greatest(v_base_price*0.1,v_base_price-v_offer.discount_value);end if;
   if v_candidate<v_best_price then v_best_price:=v_candidate;end if;
  end loop;
  v_price:=round(v_best_price,2);
  if v_price<=0 or coalesce(nullif(v_item->>'price','')::numeric,-1)<>v_price then return false;end if;
  v_expected:=v_expected+v_price*v_qty;v_menu_item:=null;
 end loop;
 if p_order_type='delivery' then v_fee:=greatest(coalesce(nullif(v_menu->'restaurant'->>'deliveryFee','')::numeric,0),0);end if;
 return p_total=v_expected+v_fee;
exception when others then return false;
end;
$function$;
revoke all on function private.validate_public_order(uuid,jsonb,numeric,text) from public;
grant execute on function private.validate_public_order(uuid,jsonb,numeric,text) to anon,authenticated;

