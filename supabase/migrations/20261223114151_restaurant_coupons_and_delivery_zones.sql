
create table if not exists public.restaurant_delivery_zones (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  name text not null check (length(trim(name)) between 2 and 100),
  fee numeric(12,2) not null default 0 check (fee >= 0),
  free_delivery_threshold numeric(12,2) not null default 0 check (free_delivery_threshold >= 0),
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create unique index if not exists restaurant_delivery_zones_name_uq
  on public.restaurant_delivery_zones(restaurant_id, lower(name));
create index if not exists restaurant_delivery_zones_rest_active_idx
  on public.restaurant_delivery_zones(restaurant_id, is_active);

create table if not exists public.restaurant_coupons (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  code text not null check (code ~ '^[A-Z0-9_-]{3,24}$'),
  description text,
  discount_type text not null check (discount_type in ('percent','fixed')),
  discount_value numeric(12,2) not null check (discount_value > 0 and (discount_type <> 'percent' or discount_value <= 90)),
  minimum_order_total numeric(12,2) not null default 0 check (minimum_order_total >= 0),
  max_discount numeric(12,2) check (max_discount is null or max_discount > 0),
  usage_limit integer check (usage_limit is null or usage_limit > 0),
  usage_count integer not null default 0 check (usage_count >= 0),
  starts_at timestamptz,
  ends_at timestamptz,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (restaurant_id, code),
  check (ends_at is null or starts_at is null or ends_at > starts_at)
);

alter table public.restaurant_orders
  add column if not exists coupon_code text,
  add column if not exists coupon_discount numeric(12,2) not null default 0 check (coupon_discount >= 0),
  add column if not exists delivery_zone_id uuid references public.restaurant_delivery_zones(id) on delete set null,
  add column if not exists delivery_fee numeric(12,2) not null default 0 check (delivery_fee >= 0);

alter table public.restaurant_delivery_zones enable row level security;
alter table public.restaurant_coupons enable row level security;

grant select, insert, update, delete on public.restaurant_delivery_zones to authenticated;
grant select, insert, update, delete on public.restaurant_coupons to authenticated;

drop policy if exists restaurant_delivery_zones_owner_manage on public.restaurant_delivery_zones;
create policy restaurant_delivery_zones_owner_manage on public.restaurant_delivery_zones
for all to authenticated
using (
  exists (select 1 from public.restaurants r where r.id = restaurant_id and r.owner_id = (select auth.uid()))
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r where r.id = restaurant_id and r.owner_id = (select auth.uid()))
  or public.is_super_admin()
);

drop policy if exists restaurant_coupons_owner_manage on public.restaurant_coupons;
create policy restaurant_coupons_owner_manage on public.restaurant_coupons
for all to authenticated
using (
  exists (select 1 from public.restaurants r where r.id = restaurant_id and r.owner_id = (select auth.uid()))
  or public.is_super_admin()
)
with check (
  exists (select 1 from public.restaurants r where r.id = restaurant_id and r.owner_id = (select auth.uid()))
  or public.is_super_admin()
);

create or replace function public.get_public_delivery_zones(p_restaurant_id uuid)
returns table(id uuid, name text, fee numeric, free_delivery_threshold numeric)
language sql
stable
security definer
set search_path = pg_catalog, public, pg_temp
as $function$
  select z.id, z.name, z.fee, z.free_delivery_threshold
  from public.restaurant_delivery_zones z
  where z.restaurant_id = p_restaurant_id
    and z.is_active
    and public.get_public_restaurant_status(p_restaurant_id)
  order by z.name;
$function$;

create or replace function public.preview_public_coupon(
  p_restaurant_id uuid,
  p_code text,
  p_subtotal numeric
)
returns jsonb
language plpgsql
stable
security definer
set search_path = pg_catalog, public, pg_temp
as $function$
declare
  v_coupon public.restaurant_coupons%rowtype;
  v_discount numeric := 0;
begin
  if p_restaurant_id is null or p_subtotal is null or p_subtotal < 0
     or length(coalesce(p_code,'')) not between 3 and 24
     or not public.get_public_restaurant_status(p_restaurant_id) then
    return jsonb_build_object('valid', false, 'discount', 0, 'message', 'الكوبون غير صالح أو غير متاح');
  end if;

  select * into v_coupon
  from public.restaurant_coupons c
  where c.restaurant_id = p_restaurant_id
    and c.code = upper(trim(p_code))
    and c.is_active
    and (c.starts_at is null or c.starts_at <= now())
    and (c.ends_at is null or c.ends_at > now())
    and (c.usage_limit is null or c.usage_count < c.usage_limit)
  limit 1;

  if not found or p_subtotal < coalesce(v_coupon.minimum_order_total,0) then
    return jsonb_build_object('valid', false, 'discount', 0, 'message', 'الكوبون غير صالح أو شروطه غير مكتملة');
  end if;

  if v_coupon.discount_type = 'percent' then
    v_discount := p_subtotal * v_coupon.discount_value / 100;
  else
    v_discount := least(p_subtotal, v_coupon.discount_value);
  end if;
  if v_coupon.max_discount is not null then v_discount := least(v_discount, v_coupon.max_discount); end if;
  v_discount := round(least(p_subtotal, greatest(0,v_discount)),2);

  return jsonb_build_object(
    'valid', true,
    'code', v_coupon.code,
    'discount', v_discount,
    'discount_type', v_coupon.discount_type,
    'discount_value', v_coupon.discount_value,
    'minimum_order_total', v_coupon.minimum_order_total,
    'max_discount', v_coupon.max_discount,
    'message', 'تم تطبيق الكوبون'
  );
end;
$function$;

create or replace function private.apply_order_commercial_options()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, private, pg_temp
as $function$
declare
  v_subtotal numeric := 0;
  v_coupon public.restaurant_coupons%rowtype;
  v_zone public.restaurant_delivery_zones%rowtype;
  v_default_fee numeric := 0;
  v_zone_count integer := 0;
  v_new_coupon_code text;
  v_release_old boolean := false;
begin
  if tg_op = 'UPDATE' and old.coupon_code is not null
     and old.coupon_code is distinct from nullif(upper(trim(coalesce(new.coupon_code,''))), '') then
    update public.restaurant_coupons
      set usage_count = greatest(0, usage_count - 1), updated_at = now()
      where restaurant_id = old.restaurant_id and code = old.coupon_code;
  end if;

  if jsonb_typeof(new.items) = 'array' then
    select coalesce(sum(greatest(0,coalesce(nullif(x->>'price','')::numeric,0)) * greatest(0,coalesce(nullif(x->>'qty','')::integer,0))),0)
      into v_subtotal
    from jsonb_array_elements(new.items) x;
  end if;

  if new.order_type = 'delivery' then
    if new.delivery_zone_id is not null then
      select * into v_zone
      from public.restaurant_delivery_zones z
      where z.id = new.delivery_zone_id and z.restaurant_id = new.restaurant_id and z.is_active
      limit 1;
      if not found then raise exception 'منطقة التوصيل المحددة غير متاحة حالياً'; end if;
      new.delivery_fee := case
        when v_zone.free_delivery_threshold > 0 and v_subtotal >= v_zone.free_delivery_threshold then 0
        else v_zone.fee
      end;
    else
      select count(*) into v_zone_count from public.restaurant_delivery_zones z
      where z.restaurant_id = new.restaurant_id and z.is_active;
      if v_zone_count > 0 then raise exception 'يرجى اختيار منطقة التوصيل'; end if;
      select greatest(coalesce(nullif(m.data->'restaurant'->>'deliveryFee','')::numeric,0),0)
        into v_default_fee from public.restaurant_menus m where m.restaurant_id = new.restaurant_id;
      new.delivery_fee := coalesce(v_default_fee,0);
    end if;
  else
    new.delivery_zone_id := null;
    new.delivery_fee := 0;
  end if;

  v_new_coupon_code := nullif(upper(trim(coalesce(new.coupon_code,''))), '');
  if v_new_coupon_code is null then
    new.coupon_code := null;
    new.coupon_discount := 0;
    return new;
  end if;

  select * into v_coupon
  from public.restaurant_coupons c
  where c.restaurant_id = new.restaurant_id
    and c.code = v_new_coupon_code
    and c.is_active
    and (c.starts_at is null or c.starts_at <= now())
    and (c.ends_at is null or c.ends_at > now())
  limit 1
  for update;

  if not found then raise exception 'الكوبون غير صالح أو منتهي'; end if;
  if v_subtotal < coalesce(v_coupon.minimum_order_total,0) then
    raise exception 'قيمة الطلب أقل من الحد الأدنى للكوبون';
  end if;

  if tg_op = 'INSERT' or old.coupon_code is distinct from v_new_coupon_code then
    if v_coupon.usage_limit is not null and v_coupon.usage_count >= v_coupon.usage_limit then
      raise exception 'انتهى عدد مرات استخدام هذا الكوبون';
    end if;
    update public.restaurant_coupons
      set usage_count = usage_count + 1, updated_at = now()
      where id = v_coupon.id;
  elsif v_coupon.usage_limit is not null and v_coupon.usage_count > v_coupon.usage_limit then
    raise exception 'تجاوز الكوبون حد الاستخدام المسموح';
  end if;

  if v_coupon.discount_type = 'percent' then
    new.coupon_discount := v_subtotal * v_coupon.discount_value / 100;
  else
    new.coupon_discount := least(v_subtotal, v_coupon.discount_value);
  end if;
  if v_coupon.max_discount is not null then
    new.coupon_discount := least(new.coupon_discount, v_coupon.max_discount);
  end if;
  new.coupon_discount := round(least(v_subtotal, greatest(0,new.coupon_discount)),2);
  new.coupon_code := v_new_coupon_code;
  return new;
end;
$function$;

create or replace function private.validate_public_order_with_options(
  p_restaurant_id uuid,
  p_items jsonb,
  p_total numeric,
  p_order_type text,
  p_coupon_code text,
  p_coupon_discount numeric,
  p_delivery_zone_id uuid,
  p_delivery_fee numeric
)
returns boolean
language plpgsql
stable
security definer
set search_path = pg_catalog, public, private, pg_temp
as $function$
declare
  v_subtotal numeric := 0;
  v_coupon public.restaurant_coupons%rowtype;
  v_zone public.restaurant_delivery_zones%rowtype;
  v_default_fee numeric := 0;
  v_expected_fee numeric := 0;
  v_expected_discount numeric := 0;
  v_zone_count integer := 0;
  v_base_total numeric := 0;
begin
  if p_restaurant_id is null or p_total is null or p_coupon_discount is null or p_delivery_fee is null
     or p_coupon_discount < 0 or p_delivery_fee < 0 or jsonb_typeof(p_items) <> 'array' then
    return false;
  end if;

  select coalesce(sum(greatest(0,coalesce(nullif(x->>'price','')::numeric,0)) * greatest(0,coalesce(nullif(x->>'qty','')::integer,0))),0)
    into v_subtotal
  from jsonb_array_elements(p_items) x;

  select greatest(coalesce(nullif(m.data->'restaurant'->>'deliveryFee','')::numeric,0),0)
    into v_default_fee
  from public.restaurant_menus m where m.restaurant_id=p_restaurant_id;
  v_default_fee := coalesce(v_default_fee,0);

  if p_order_type = 'delivery' then
    if p_delivery_zone_id is not null then
      select * into v_zone from public.restaurant_delivery_zones z
      where z.id=p_delivery_zone_id and z.restaurant_id=p_restaurant_id and z.is_active limit 1;
      if not found then return false; end if;
      v_expected_fee := case when v_zone.free_delivery_threshold>0 and v_subtotal>=v_zone.free_delivery_threshold then 0 else v_zone.fee end;
    else
      select count(*) into v_zone_count from public.restaurant_delivery_zones z
      where z.restaurant_id=p_restaurant_id and z.is_active;
      if v_zone_count>0 then return false; end if;
      v_expected_fee := v_default_fee;
    end if;
  else
    if p_delivery_zone_id is not null then return false; end if;
    v_expected_fee := 0;
  end if;

  if round(p_delivery_fee,2) <> round(v_expected_fee,2) then return false; end if;

  if nullif(upper(trim(coalesce(p_coupon_code,''))),'') is not null then
    select * into v_coupon from public.restaurant_coupons c
    where c.restaurant_id=p_restaurant_id and c.code=upper(trim(p_coupon_code))
      and c.is_active and (c.starts_at is null or c.starts_at<=now())
      and (c.ends_at is null or c.ends_at>now())
      and (c.usage_limit is null or c.usage_count<=c.usage_limit)
    limit 1;
    if not found or v_subtotal<coalesce(v_coupon.minimum_order_total,0) then return false; end if;
    if v_coupon.discount_type='percent' then
      v_expected_discount:=v_subtotal*v_coupon.discount_value/100;
    else
      v_expected_discount:=least(v_subtotal,v_coupon.discount_value);
    end if;
    if v_coupon.max_discount is not null then v_expected_discount:=least(v_expected_discount,v_coupon.max_discount); end if;
    v_expected_discount:=round(least(v_subtotal,greatest(0,v_expected_discount)),2);
  else
    if coalesce(p_coupon_discount,0)<>0 then return false; end if;
  end if;

  if round(p_coupon_discount,2)<>round(v_expected_discount,2) then return false; end if;
  v_base_total := p_total + v_expected_discount - v_expected_fee + case when p_order_type='delivery' then v_default_fee else 0 end;

  return round(p_total,2)=round(v_subtotal-v_expected_discount+v_expected_fee,2)
    and private.validate_public_order(p_restaurant_id,p_items,v_base_total,p_order_type);
exception when others then
  return false;
end;
$function$;

drop trigger if exists restaurant_orders_apply_commercial_options on public.restaurant_orders;
create trigger restaurant_orders_apply_commercial_options
before insert or update of restaurant_id, order_type, items, total, coupon_code, delivery_zone_id
on public.restaurant_orders
for each row execute function private.apply_order_commercial_options();

create or replace function private.release_deleted_order_coupon()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, pg_temp
as $function$
begin
  if old.coupon_code is not null then
    update public.restaurant_coupons
      set usage_count = greatest(0,usage_count-1), updated_at=now()
      where restaurant_id=old.restaurant_id and code=old.coupon_code;
  end if;
  return old;
end;
$function$;
drop trigger if exists restaurant_orders_release_coupon_after_delete on public.restaurant_orders;
create trigger restaurant_orders_release_coupon_after_delete
after delete on public.restaurant_orders
for each row execute function private.release_deleted_order_coupon();

drop policy if exists restaurant_orders_customer_insert on public.restaurant_orders;
create policy restaurant_orders_customer_insert on public.restaurant_orders
for insert to anon, authenticated
with check (
  status = 'pending'
  and order_code ~ '^[A-F0-9]{20}$'
  and order_type = any (array['delivery','pickup','dine_in'])
  and total >= 0
  and coalesce(coupon_discount,0) >= 0
  and coalesce(delivery_fee,0) >= 0
  and length(coalesce(coupon_code,'')) <= 24
  and length(coalesce(customer_name,'')) <= 120
  and length(coalesce(customer_phone,'')) <= 40
  and length(coalesce(customer_address,'')) <= 500
  and length(coalesce(notes,'')) <= 1000
  and jsonb_typeof(items) = 'array'
  and jsonb_array_length(items) between 1 and 100
  and (order_type <> 'delivery' or (
    length(trim(coalesce(customer_name,''))) between 1 and 120
    and length(trim(coalesce(customer_phone,''))) between 5 and 40
    and length(trim(coalesce(customer_address,''))) between 1 and 500
  ))
  and (branch_id is null or private.is_public_active_branch(restaurant_id,branch_id))
  and public.get_public_restaurant_status(restaurant_id)
  and private.validate_public_order_with_options(
    restaurant_id,items,total,order_type,coupon_code,coupon_discount,delivery_zone_id,delivery_fee
  )
);

create or replace function public.replace_public_order(
  p_restaurant_id uuid,
  p_order_code text,
  p_customer_name text,
  p_customer_phone text,
  p_customer_address text,
  p_order_type text,
  p_items jsonb,
  p_total numeric,
  p_notes text,
  p_coupon_code text,
  p_delivery_zone_id uuid
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, private, pg_temp
as $function$
declare
  v_order_id uuid;
  v_order public.restaurant_orders%rowtype;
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
  if p_order_type='delivery' and (
    length(trim(coalesce(p_customer_name,''))) not between 1 and 120
    or length(trim(coalesce(p_customer_phone,''))) not between 5 and 40
    or length(trim(coalesce(p_customer_address,''))) not between 1 and 500
  ) then return false; end if;
  if not public.get_public_restaurant_status(p_restaurant_id) then return false; end if;

  select o.id into v_order_id
  from public.restaurant_orders o
  where o.restaurant_id=p_restaurant_id and o.order_code=p_order_code and o.status='pending'
  order by o.created_at desc limit 1 for update;
  if v_order_id is null then return false; end if;

  update public.restaurant_orders
  set customer_name=nullif(trim(coalesce(p_customer_name,'')),''),
      customer_phone=nullif(trim(coalesce(p_customer_phone,'')),''),
      customer_address=nullif(trim(coalesce(p_customer_address,'')),''),
      order_type=p_order_type,
      items=p_items,
      total=p_total,
      notes=nullif(trim(coalesce(p_notes,'')),''),
      coupon_code=nullif(upper(trim(coalesce(p_coupon_code,''))),''),
      delivery_zone_id=p_delivery_zone_id,
      status='pending',
      eta_minutes=null,
      is_replacement=true,
      updated_at=now()
  where id=v_order_id and status='pending';

  select * into v_order from public.restaurant_orders where id=v_order_id;
  if not found or not private.validate_public_order_with_options(
    v_order.restaurant_id,v_order.items,v_order.total,v_order.order_type,
    v_order.coupon_code,v_order.coupon_discount,v_order.delivery_zone_id,v_order.delivery_fee
  ) then
    raise exception 'تعذر التحقق من أسعار الطلب أو الكوبون أو منطقة التوصيل';
  end if;
  return true;
end;
$function$;

revoke all on function public.get_public_delivery_zones(uuid) from public;
revoke all on function public.get_public_delivery_zones(uuid) from authenticated;
grant execute on function public.get_public_delivery_zones(uuid) to anon, authenticated;

revoke all on function public.preview_public_coupon(uuid,text,numeric) from public;
grant execute on function public.preview_public_coupon(uuid,text,numeric) to anon, authenticated;

revoke all on function private.apply_order_commercial_options() from public, anon, authenticated;
revoke all on function private.release_deleted_order_coupon() from public, anon, authenticated;
revoke all on function private.validate_public_order_with_options(uuid,jsonb,numeric,text,text,numeric,uuid,numeric) from public;
grant execute on function private.validate_public_order_with_options(uuid,jsonb,numeric,text,text,numeric,uuid,numeric) to anon, authenticated;

revoke all on function public.replace_public_order(uuid,text,text,text,text,text,jsonb,numeric,text,text,uuid) from public;
grant execute on function public.replace_public_order(uuid,text,text,text,text,text,jsonb,numeric,text,text,uuid) to anon, authenticated;

