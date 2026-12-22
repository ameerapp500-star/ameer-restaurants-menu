begin;
grant select,insert on public.restaurant_applications to authenticated;
create or replace function private.validate_public_order(p_restaurant_id uuid,p_items jsonb,p_total numeric,p_order_type text)
returns boolean language plpgsql security invoker
set search_path=pg_catalog,public,private,pg_temp as $function$
declare v_menu jsonb; v_item jsonb; v_menu_item jsonb; v_variant jsonb; v_qty integer; v_price numeric;
v_expected numeric:=0; v_fee numeric:=0; v_variant_label text; v_raw text;
begin
if p_restaurant_id is null or p_total is null or p_total<0 or p_order_type not in ('delivery','pickup','dine_in')
or jsonb_typeof(p_items)<>'array' or jsonb_array_length(p_items)<1 or jsonb_array_length(p_items)>100 then return false; end if;
if not public.get_public_restaurant_status(p_restaurant_id) then return false; end if;
select m.data into v_menu from public.restaurant_menus m where m.restaurant_id=p_restaurant_id;
if v_menu is null or jsonb_typeof(v_menu->'items')<>'array' then return false; end if;
if coalesce((v_menu->'restaurant'->>'orderingEnabled')::boolean,true)=false then return false; end if;
for v_item in select value from jsonb_array_elements(p_items) loop
 if coalesce(v_item->>'qty','') !~ '^[1-9][0-9]{0,2}$' then return false; end if;
 v_qty:=(v_item->>'qty')::integer; if v_qty>100 then return false; end if;
 select value into v_menu_item from jsonb_array_elements(v_menu->'items') where value->>'id'=v_item->>'id' limit 1;
 if v_menu_item is null or coalesce((v_menu_item->>'available')::boolean,true)=false or coalesce(v_item->>'name','')<>coalesce(v_menu_item->>'name','') then return false; end if;
 v_variant_label:=coalesce(v_item->>'variant',''); v_variant:=null;
 if jsonb_typeof(v_menu_item->'variants')='array' and jsonb_array_length(v_menu_item->'variants')>0 then
  select value into v_variant from jsonb_array_elements(v_menu_item->'variants') where value->>'label'=v_variant_label limit 1;
  if v_variant is null then return false; end if;
  v_price:=coalesce(nullif(v_variant->>'price','')::numeric,0);
  if v_price<=0 then v_price:=coalesce(nullif(v_menu_item->>'price','')::numeric,0); end if;
 else
  if v_variant_label<>'' then return false; end if;
  v_price:=coalesce(nullif(v_menu_item->>'price','')::numeric,0);
 end if;
 if v_price<=0 then
  v_raw:=substring(coalesce(v_menu_item->>'name','') from '\\(([0-9][0-9,]*)\\)');
  if v_raw is not null then v_price:=replace(v_raw,',','')::numeric; end if;
 end if;
 if v_price<=0 or coalesce(nullif(v_item->>'price','')::numeric,-1)<>v_price then return false; end if;
 v_expected:=v_expected+(v_price*v_qty); v_menu_item:=null;
end loop;
if p_order_type='delivery' then v_fee:=greatest(coalesce(nullif(v_menu->'restaurant'->>'deliveryFee','')::numeric,0),0); end if;
return p_total=v_expected+v_fee;
exception when others then return false;
end;
$function$;
commit;
