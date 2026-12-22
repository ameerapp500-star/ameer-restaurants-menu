-- AMEER RESTAURANTS MENU: staff, branches, offers, reports and plan entitlements.
-- This migration is the consolidated source representation of the live schema changes
-- applied to the isolated Ameer Menu Supabase project on 2026-12-22.

create table if not exists public.restaurant_branches (
 id uuid primary key default gen_random_uuid(),
 restaurant_id uuid not null references public.restaurants(id) on delete cascade,
 name text not null check(length(trim(name)) between 2 and 100),
 slug text not null check(slug ~ '^[a-z0-9-]{2,60}$'),
 phone text,address text,whatsapp text,
 is_active boolean not null default true,
 created_at timestamptz not null default now(),updated_at timestamptz not null default now(),
 unique(restaurant_id,slug),unique(restaurant_id,id)
);
create table if not exists public.restaurant_staff (
 id uuid primary key default gen_random_uuid(),
 restaurant_id uuid not null references public.restaurants(id) on delete cascade,
 user_id uuid not null references auth.users(id) on delete cascade,
 branch_id uuid,
 role text not null default 'order_manager' check(role in('manager','order_manager','menu_editor')),
 is_active boolean not null default true,
 created_at timestamptz not null default now(),updated_at timestamptz not null default now(),
 unique(restaurant_id,user_id),
 constraint restaurant_staff_branch_fk foreign key(restaurant_id,branch_id)
  references public.restaurant_branches(restaurant_id,id) on delete cascade
);
create table if not exists public.restaurant_offers (
 id uuid primary key default gen_random_uuid(),
 restaurant_id uuid not null references public.restaurants(id) on delete cascade,
 title text not null check(length(trim(title)) between 2 and 100),
 description text,
 discount_type text not null check(discount_type in('percent','fixed')),
 discount_value numeric(12,2) not null check(discount_value>0),
 applies_to text not null default 'all' check(applies_to in('all','category','items')),
 target_ids text[] not null default '{}',
 starts_at timestamptz,ends_at timestamptz,
 is_active boolean not null default true,
 created_at timestamptz not null default now(),updated_at timestamptz not null default now(),
 check(discount_type<>'percent' or discount_value<=90),
 check(ends_at is null or starts_at is null or ends_at>starts_at)
);
alter table public.restaurant_orders add column if not exists branch_id uuid;
alter table public.restaurant_orders drop constraint if exists restaurant_orders_branch_fk;
alter table public.restaurant_orders add constraint restaurant_orders_branch_fk
 foreign key(restaurant_id,branch_id) references public.restaurant_branches(restaurant_id,id) on delete set null (branch_id);

insert into public.restaurant_branches(restaurant_id,name,slug)
select r.id,'الفرع الرئيسي','main' from public.restaurants r
where not exists(select 1 from public.restaurant_branches b where b.restaurant_id=r.id);

create or replace function private.restaurant_plan_resource_limits(p_restaurant_id uuid)
returns table(plan_type text,max_staff integer,max_branches integer,max_active_offers integer)
language sql stable security definer set search_path=pg_catalog,public as $$
 select coalesce(s.plan_type,'trial'),
  case coalesce(s.plan_type,'trial') when 'premium' then 15 when 'pro' then 5 else 1 end,
  case coalesce(s.plan_type,'trial') when 'premium' then 5 else 1 end,
  case coalesce(s.plan_type,'trial') when 'premium' then null when 'pro' then 20 else 0 end
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id where r.id=p_restaurant_id;
$$;

create or replace function private.is_restaurant_owner_or_admin(p_restaurant_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public as $$
 select exists(select 1 from public.restaurants r where r.id=p_restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin();
$$;
create or replace function private.is_restaurant_staff(p_restaurant_id uuid,p_roles text[] default null)
returns boolean language sql stable security definer set search_path=pg_catalog,public as $$
 select exists(select 1 from public.restaurant_staff s where s.restaurant_id=p_restaurant_id
 and s.user_id=(select auth.uid()) and s.is_active and (p_roles is null or s.role=any(p_roles)));
$$;
create or replace function private.staff_can_access_order(p_restaurant_id uuid,p_branch_id uuid,p_roles text[])
returns boolean language sql stable security definer set search_path=pg_catalog,public as $$
 select exists(select 1 from public.restaurant_staff s where s.restaurant_id=p_restaurant_id
 and s.user_id=(select auth.uid()) and s.is_active and s.role=any(p_roles)
 and (s.branch_id is null or s.branch_id is not distinct from p_branch_id));
$$;

create or replace function private.enforce_restaurant_resource_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_owner uuid;v_limit integer;v_count integer;v_plan text;
begin
 if tg_table_name='restaurant_branches' then
  select owner_id into v_owner from public.restaurants where id=new.restaurant_id;
  if v_owner is distinct from auth.uid() and not public.is_super_admin()
   and not(auth.uid() is null and new.slug='main' and tg_op='INSERT') then raise exception 'غير مخول لإدارة الفروع';end if;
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
end;$$;
drop trigger if exists restaurant_branches_plan_limit on public.restaurant_branches;
create trigger restaurant_branches_plan_limit before insert or update on public.restaurant_branches for each row execute function private.enforce_restaurant_resource_limits();
drop trigger if exists restaurant_staff_plan_limit on public.restaurant_staff;
create trigger restaurant_staff_plan_limit before insert or update on public.restaurant_staff for each row execute function private.enforce_restaurant_resource_limits();
drop trigger if exists restaurant_offers_plan_limit on public.restaurant_offers;
create trigger restaurant_offers_plan_limit before insert or update on public.restaurant_offers for each row execute function private.enforce_restaurant_resource_limits();

create or replace function private.create_primary_branch()
returns trigger language plpgsql security definer set search_path=pg_catalog,public as $$
begin
 insert into public.restaurant_branches(restaurant_id,name,slug) values(new.id,'الفرع الرئيسي','main') on conflict(restaurant_id,slug) do nothing;
 return new;
end;$$;
drop trigger if exists create_primary_branch_after_restaurant on public.restaurants;
create trigger create_primary_branch_after_restaurant after insert on public.restaurants for each row execute function private.create_primary_branch();

create or replace function public.get_restaurant_access(p_restaurant_id uuid)
returns text language plpgsql stable security definer set search_path=pg_catalog,public,private as $$
declare v_owner uuid;v_role text;
begin
 select owner_id into v_owner from public.restaurants where id=p_restaurant_id;
 if not found then return null;end if;
 if v_owner=(select auth.uid()) then return 'owner';end if;
 if public.is_super_admin() then return 'super_admin';end if;
 select role into v_role from public.restaurant_staff where restaurant_id=p_restaurant_id and user_id=(select auth.uid()) and is_active;
 return v_role;
end;$$;
revoke all on function public.get_restaurant_access(uuid) from public,anon;
grant execute on function public.get_restaurant_access(uuid) to authenticated;

create or replace function public.add_restaurant_staff_by_email(p_restaurant_id uuid,p_email text,p_role text,p_branch_id uuid default null)
returns uuid language plpgsql security definer set search_path=pg_catalog,public,private,auth as $$
declare v_user uuid;v_owner uuid;v_count integer;v_limit integer;v_id uuid;
begin
 select owner_id into v_owner from public.restaurants where id=p_restaurant_id;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then raise exception 'غير مخول لإضافة موظفين';end if;
 if p_role not in('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة';end if;
 if p_email is null or length(trim(p_email))<5 or length(trim(p_email))>254 then raise exception 'البريد الإلكتروني غير صالح';end if;
 select id into v_user from auth.users where lower(email)=lower(trim(p_email)) and email_confirmed_at is not null limit 1;
 if v_user is null then raise exception 'هذا البريد غير مسجل أو لم يتم تأكيده بعد. يجب على الموظف إنشاء الحساب وتأكيد البريد أولاً.';end if;
 if v_user=v_owner then raise exception 'لا يمكن إضافة المالك كموظف';end if;
 select max_staff into v_limit from private.restaurant_plan_resource_limits(p_restaurant_id);
 select count(*) into v_count from public.restaurant_staff where restaurant_id=p_restaurant_id and is_active and user_id<>v_user;
 if v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit;end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=p_restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح';end if;
 insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active) values(p_restaurant_id,v_user,p_branch_id,p_role,true)
 on conflict(restaurant_id,user_id) do update set branch_id=excluded.branch_id,role=excluded.role,is_active=true returning id into v_id;
 return v_id;
end;$$;
revoke all on function public.add_restaurant_staff_by_email(uuid,text,text,uuid) from public,anon;
grant execute on function public.add_restaurant_staff_by_email(uuid,text,text,uuid) to authenticated;

create or replace function public.get_restaurant_staff(p_restaurant_id uuid)
returns table(id uuid,email text,role text,branch_id uuid,is_active boolean)
language plpgsql stable security definer set search_path=pg_catalog,public,auth,private as $$
begin
 if not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لعرض الموظفين';end if;
 return query select s.id,u.email::text,s.role,s.branch_id,s.is_active from public.restaurant_staff s join auth.users u on u.id=s.user_id
 where s.restaurant_id=p_restaurant_id order by s.created_at;
end;$$;
revoke all on function public.get_restaurant_staff(uuid) from public,anon;
grant execute on function public.get_restaurant_staff(uuid) to authenticated;

create or replace function public.get_public_restaurant_branches(p_restaurant_id uuid)
returns table(id uuid,name text,phone text,address text,whatsapp text)
language sql stable security definer set search_path=pg_catalog,public as $$
 select b.id,b.name,b.phone,b.address,b.whatsapp from public.restaurant_branches b
 where b.restaurant_id=p_restaurant_id and b.is_active and public.get_public_restaurant_status(p_restaurant_id)
 order by b.created_at,b.name;
$$;
create or replace function public.get_public_restaurant_offers(p_restaurant_id uuid)
returns table(id uuid,title text,description text,discount_type text,discount_value numeric,applies_to text,target_ids text[],starts_at timestamptz,ends_at timestamptz)
language sql stable security definer set search_path=pg_catalog,public as $$
 select o.id,o.title,o.description,o.discount_type,o.discount_value,o.applies_to,o.target_ids,o.starts_at,o.ends_at
 from public.restaurant_offers o where o.restaurant_id=p_restaurant_id and o.is_active
 and (o.starts_at is null or o.starts_at<=now()) and (o.ends_at is null or o.ends_at>now())
 and public.get_public_restaurant_status(p_restaurant_id) order by o.created_at desc;
$$;
revoke all on function public.get_public_restaurant_branches(uuid),public.get_public_restaurant_offers(uuid) from public;
grant execute on function public.get_public_restaurant_branches(uuid),public.get_public_restaurant_offers(uuid) to anon,authenticated;

create or replace function private.is_public_active_branch(p_restaurant_id uuid,p_branch_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public as $
 select exists(select 1 from public.restaurant_branches b where b.id=p_branch_id and b.restaurant_id=p_restaurant_id and b.is_active)
 and public.get_public_restaurant_status(p_restaurant_id);
$;
revoke all on function private.is_public_active_branch(uuid,uuid) from public;
grant execute on function private.is_public_active_branch(uuid,uuid) to anon,authenticated;

create or replace function public.get_restaurant_plan_usage(p_restaurant_id uuid)
returns jsonb language plpgsql security definer set search_path=pg_catalog,public,storage,private as $$
declare v_slug text;v_owner uuid;v_items integer:=0;v_images integer:=0;v_staff integer:=0;v_branches integer:=0;v_limits record;
begin
 select r.slug,r.owner_id into v_slug,v_owner from public.restaurants r where r.id=p_restaurant_id;
 if not found then raise exception 'المطعم غير موجود';end if;
 if v_owner is distinct from auth.uid() and not public.is_super_admin() and not private.is_restaurant_staff(p_restaurant_id,array['manager','order_manager','menu_editor']) then raise exception 'غير مخول لعرض استخدام هذا المطعم';end if;
 select * into v_limits from private.plan_limits_for_restaurant(p_restaurant_id);
 select coalesce(jsonb_array_length(m.data->'items'),0) into v_items from public.restaurant_menus m where m.restaurant_id=p_restaurant_id;
 select count(*)::integer into v_images from storage.objects o where o.bucket_id='menu-media' and (storage.foldername(o.name))[1]='restaurants' and (storage.foldername(o.name))[2]=v_slug and o.archived_at is null and not o.is_delete_marker;
 select count(*)::integer into v_staff from public.restaurant_staff s where s.restaurant_id=p_restaurant_id and s.is_active;
 select count(*)::integer into v_branches from public.restaurant_branches b where b.restaurant_id=p_restaurant_id and b.is_active;
 return jsonb_build_object('plan_type',v_limits.plan_type,'items_used',coalesce(v_items,0),'item_limit',v_limits.max_items,'images_used',v_images,'image_limit',v_limits.max_images,'staff_used',v_staff,'staff_limit',(select max_staff from private.restaurant_plan_resource_limits(p_restaurant_id)),'branches_used',v_branches,'branch_limit',(select max_branches from private.restaurant_plan_resource_limits(p_restaurant_id)));
end;$$;
revoke all on function public.get_restaurant_plan_usage(uuid) from public,anon;
grant execute on function public.get_restaurant_plan_usage(uuid) to authenticated;

-- Keep owner and staff RLS policies consolidated to avoid duplicate permissive policies.
drop policy if exists restaurant_branches_owner_manage on public.restaurant_branches;
create policy restaurant_branches_owner_manage on public.restaurant_branches for all to authenticated
using(private.is_restaurant_owner_or_admin(restaurant_id)) with check(private.is_restaurant_owner_or_admin(restaurant_id));
drop policy if exists restaurant_staff_owner_manage on public.restaurant_staff;
create policy restaurant_staff_owner_manage on public.restaurant_staff for all to authenticated
using(private.is_restaurant_owner_or_admin(restaurant_id)) with check(private.is_restaurant_owner_or_admin(restaurant_id));
drop policy if exists restaurant_offers_owner_manage on public.restaurant_offers;
create policy restaurant_offers_owner_manage on public.restaurant_offers for all to authenticated
using(private.is_restaurant_owner_or_admin(restaurant_id)) with check(private.is_restaurant_owner_or_admin(restaurant_id));

drop policy if exists restaurant_menus_staff_select on public.restaurant_menus;
drop policy if exists restaurant_menus_staff_update on public.restaurant_menus;
drop policy if exists restaurant_menus_owner_select on public.restaurant_menus;
create policy restaurant_menus_owner_select on public.restaurant_menus for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']));
drop policy if exists restaurant_menus_owner_update on public.restaurant_menus;
create policy restaurant_menus_owner_update on public.restaurant_menus for update to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']));

drop policy if exists restaurant_orders_staff_select on public.restaurant_orders;
drop policy if exists restaurant_orders_staff_update on public.restaurant_orders;
drop policy if exists restaurant_orders_staff_delete on public.restaurant_orders;
drop policy if exists restaurant_orders_owner_select on public.restaurant_orders;
create policy restaurant_orders_owner_select on public.restaurant_orders for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_owner_update on public.restaurant_orders;
create policy restaurant_orders_owner_update on public.restaurant_orders for update to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_owner_delete on public.restaurant_orders;
create policy restaurant_orders_owner_delete on public.restaurant_orders for delete to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_can_access_order(restaurant_id,branch_id,array['manager']));

drop policy if exists restaurants_staff_select on public.restaurants;
drop policy if exists restaurants_owner_select on public.restaurants;
create policy restaurants_owner_select on public.restaurants for select to authenticated
using(owner_id=(select auth.uid()) or public.is_super_admin() or private.is_restaurant_staff(id,array['manager','order_manager','menu_editor']));
drop policy if exists subscriptions_staff_select on public.subscriptions;
drop policy if exists subscriptions_owner_select on public.subscriptions;
create policy subscriptions_owner_select on public.subscriptions for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.is_restaurant_staff(restaurant_id,array['manager','order_manager','menu_editor']));

drop policy if exists restaurant_orders_customer_insert on public.restaurant_orders;
create policy restaurant_orders_customer_insert on public.restaurant_orders for insert to anon,authenticated with check(
 status='pending' and order_code ~ '^[A-F0-9]{20}$' and order_type=any(array['delivery','pickup','dine_in']) and total>=0
 and length(coalesce(customer_name,''))<=120 and length(coalesce(customer_phone,''))<=40 and length(coalesce(customer_address,''))<=500 and length(coalesce(notes,''))<=1000
 and jsonb_typeof(items)='array' and jsonb_array_length(items) between 1 and 100
 and (order_type<>'delivery' or (length(trim(coalesce(customer_name,''))) between 1 and 120 and length(trim(coalesce(customer_phone,''))) between 5 and 40 and length(trim(coalesce(customer_address,''))) between 1 and 500))
 and (branch_id is null or private.is_public_active_branch(restaurant_id,branch_id))
 and public.get_public_restaurant_status(restaurant_id) and private.validate_public_order(restaurant_id,items,total,order_type)
);

create index if not exists restaurant_branches_restaurant_active_idx on public.restaurant_branches(restaurant_id,is_active);
create index if not exists restaurant_staff_user_restaurant_idx on public.restaurant_staff(user_id,restaurant_id) where is_active;
create index if not exists restaurant_staff_restaurant_branch_idx on public.restaurant_staff(restaurant_id,branch_id);
create index if not exists restaurant_offers_public_idx on public.restaurant_offers(restaurant_id,is_active,starts_at,ends_at);
create index if not exists restaurant_orders_branch_created_idx on public.restaurant_orders(restaurant_id,branch_id,created_at desc);

alter table public.restaurant_branches enable row level security;
alter table public.restaurant_staff enable row level security;
alter table public.restaurant_offers enable row level security;
grant select,insert,update,delete on public.restaurant_branches,public.restaurant_staff,public.restaurant_offers to authenticated;

-- Customer price validation applies the best matching active discount before comparing item prices and order total.
create or replace function private.validate_public_order(p_restaurant_id uuid,p_items jsonb,p_total numeric,p_order_type text)
returns boolean language plpgsql security definer set search_path=pg_catalog,public,pg_temp as $$
declare
 v_menu jsonb;v_item jsonb;v_menu_item jsonb;v_variant jsonb;v_qty integer;v_price numeric;v_base_price numeric;v_candidate numeric;v_best_price numeric;
 v_expected numeric:=0;v_fee numeric:=0;v_variant_label text;v_raw text;v_offer record;
begin
 if p_restaurant_id is null or p_total is null or p_total<0 or p_order_type not in('delivery','pickup','dine_in') or jsonb_typeof(p_items)<>'array' or jsonb_array_length(p_items)<1 or jsonb_array_length(p_items)>100 then return false;end if;
 if not public.get_public_restaurant_status(p_restaurant_id) then return false;end if;
 select data into v_menu from public.restaurant_menus where restaurant_id=p_restaurant_id;
 if v_menu is null or jsonb_typeof(v_menu->'items')<>'array' or coalesce((v_menu->'restaurant'->>'orderingEnabled')::boolean,true)=false then return false;end if;
 for v_item in select value from jsonb_array_elements(p_items) loop
  if coalesce(v_item->>'qty','') !~ '^[1-9][0-9]{0,2}$' then return false;end if;v_qty:=(v_item->>'qty')::integer;if v_qty>100 then return false;end if;
  select value into v_menu_item from jsonb_array_elements(v_menu->'items') where value->>'id'=v_item->>'id' limit 1;
  if v_menu_item is null or coalesce((v_menu_item->>'available')::boolean,true)=false or coalesce(v_item->>'name','')<>coalesce(v_menu_item->>'name','') then return false;end if;
  v_variant_label:=coalesce(v_item->>'variant','');v_variant:=null;
  if jsonb_typeof(v_menu_item->'variants')='array' and jsonb_array_length(v_menu_item->'variants')>0 then
   select value into v_variant from jsonb_array_elements(v_menu_item->'variants') where value->>'label'=v_variant_label limit 1;
   if v_variant is null then return false;end if;v_price:=coalesce(nullif(v_variant->>'price','')::numeric,0);
   if v_price<=0 then v_price:=coalesce(nullif(v_menu_item->>'price','')::numeric,0);end if;
  else if v_variant_label<>'' then return false;end if;v_price:=coalesce(nullif(v_menu_item->>'price','')::numeric,0);end if;
  if v_price<=0 then v_raw:=substring(coalesce(v_menu_item->>'name','') from '\\(([0-9][0-9,]*)\\)');if v_raw is not null then v_price:=replace(v_raw,',','')::numeric;end if;end if;
  v_base_price:=v_price;v_best_price:=v_price;
  for v_offer in select discount_type,discount_value from public.restaurant_offers where restaurant_id=p_restaurant_id and is_active
   and (starts_at is null or starts_at<=now()) and (ends_at is null or ends_at>now())
   and (applies_to='all' or (applies_to='category' and target_ids @> array[coalesce(v_menu_item->>'categoryId','')]) or (applies_to='items' and target_ids @> array[coalesce(v_menu_item->>'id','')]))
  loop
   if v_offer.discount_type='percent' then v_candidate:=v_base_price*(1-v_offer.discount_value/100);else v_candidate:=greatest(v_base_price*0.1,v_base_price-v_offer.discount_value);end if;
   if v_candidate<v_best_price then v_best_price:=v_candidate;end if;
  end loop;
  v_price:=round(v_best_price,2);
  if v_price<=0 or coalesce(nullif(v_item->>'price','')::numeric,-1)<>v_price then return false;end if;
  v_expected:=v_expected+v_price*v_qty;v_menu_item:=null;
 end loop;
 if p_order_type='delivery' then v_fee:=greatest(coalesce(nullif(v_menu->'restaurant'->>'deliveryFee','')::numeric,0),0);end if;
 return p_total=v_expected+v_fee;
exception when others then return false;
end;$$;
revoke all on function private.validate_public_order(uuid,jsonb,numeric,text) from public;
grant execute on function private.validate_public_order(uuid,jsonb,numeric,text) to anon,authenticated;

-- Staff menu and media access is limited by role; order access is branch-scoped.
create or replace function private.enforce_restaurant_menu_plan_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private as $$
declare v_owner uuid;v_max_items integer;v_count integer;v_role text;v_sub_status text;v_payment_status text;v_expires timestamptz;v_trial_ends timestamptz;v_plan text;
begin
 select r.owner_id,s.status,s.payment_status,s.expires_at,s.trial_ends_at,s.plan_type into v_owner,v_sub_status,v_payment_status,v_expires,v_trial_ends,v_plan
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id where r.id=new.restaurant_id;
 if v_owner is distinct from auth.uid() and not public.is_super_admin() then
  select role into v_role from public.restaurant_staff where restaurant_id=new.restaurant_id and user_id=(select auth.uid()) and is_active;
  if v_role not in('manager','menu_editor') then raise exception 'غير مخول لتعديل المنيو';end if;
 end if;
 if v_sub_status is distinct from 'active' or (coalesce(v_plan,'trial')='trial' and coalesce(v_trial_ends,v_expires,'-infinity'::timestamptz)<=now())
 or (coalesce(v_plan,'trial')<>'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires,'-infinity'::timestamptz)<=now())) then raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';end if;
 if position('data:image/' in lower(new.data::text))>0 then raise exception 'ارفع الصور من معرض المنصة إلى التخزين';end if;
 select max_items into v_max_items from private.plan_limits_for_restaurant(new.restaurant_id);v_count:=coalesce(jsonb_array_length(new.data->'items'),0);
 if v_max_items is not null and v_count>v_max_items then raise exception 'تجاوزت حد الأصناف في باقتك: الحد % صنفاً',v_max_items;end if;
 return new;
end;$$;
create or replace function private.enforce_menu_media_plan_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,storage,private as $$
declare v_slug text;v_owner uuid;v_restaurant_id uuid;v_max_images integer;v_count integer;v_role text;v_sub_status text;v_payment_status text;v_expires timestamptz;v_trial_ends timestamptz;v_plan text;
begin
 if new.bucket_id<>'menu-media' then return new;end if;
 if (storage.foldername(new.name))[1]<>'restaurants' or coalesce((storage.foldername(new.name))[2],'')='' then raise exception 'مسار الصورة غير صالح';end if;v_slug:=(storage.foldername(new.name))[2];
 select r.id,r.owner_id,s.status,s.payment_status,s.expires_at,s.trial_ends_at,s.plan_type into v_restaurant_id,v_owner,v_sub_status,v_payment_status,v_expires,v_trial_ends,v_plan
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id where r.slug=v_slug;
 if v_restaurant_id is null then raise exception 'المطعم غير موجود';end if;
 if v_owner is distinct from auth.uid() and not public.is_super_admin() then
  select role into v_role from public.restaurant_staff where restaurant_id=v_restaurant_id and user_id=(select auth.uid()) and is_active;
  if v_role not in('manager','menu_editor') then raise exception 'غير مخول لرفع الصور';end if;
 end if;
 if v_sub_status is distinct from 'active' or (coalesce(v_plan,'trial')='trial' and coalesce(v_trial_ends,v_expires,'-infinity'::timestamptz)<=now())
 or (coalesce(v_plan,'trial')<>'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires,'-infinity'::timestamptz)<=now())) then raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';end if;
 select max_images into v_max_images from private.plan_limits_for_restaurant(v_restaurant_id);
 if tg_op='UPDATE' then select count(*)::integer into v_count from storage.objects o where o.bucket_id='menu-media' and (storage.foldername(o.name))[2]=v_slug and o.id<>old.id and o.archived_at is null and not o.is_delete_marker;
 else select count(*)::integer into v_count from storage.objects o where o.bucket_id='menu-media' and (storage.foldername(o.name))[2]=v_slug and o.archived_at is null and not o.is_delete_marker;end if;
 if v_count>=v_max_images then raise exception 'وصلت حد الصور في باقتك: الحد % صورة',v_max_images;end if;return new;
end;$$;

drop policy if exists menu_media_owner_upload on storage.objects;
create policy menu_media_owner_upload on storage.objects for insert to authenticated with check(bucket_id='menu-media' and (
 public.is_super_admin() or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid()))
 or exists(select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id where r.slug=(storage.foldername(storage.objects.name))[2] and s.user_id=(select auth.uid()) and s.is_active and s.role in('manager','menu_editor'))));
drop policy if exists menu_media_owner_update on storage.objects;
create policy menu_media_owner_update on storage.objects for update to authenticated
using(bucket_id='menu-media' and (public.is_super_admin() or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid())) or exists(select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id where r.slug=(storage.foldername(storage.objects.name))[2] and s.user_id=(select auth.uid()) and s.is_active and s.role in('manager','menu_editor'))))
with check(bucket_id='menu-media' and (public.is_super_admin() or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid())) or exists(select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id where r.slug=(storage.foldername(storage.objects.name))[2] and s.user_id=(select auth.uid()) and s.is_active and s.role in('manager','menu_editor'))));

revoke all on function private.restaurant_plan_resource_limits(uuid),private.is_restaurant_owner_or_admin(uuid),private.is_restaurant_staff(uuid,text[]),private.staff_can_access_order(uuid,uuid,text[]),private.enforce_restaurant_resource_limits(),private.create_primary_branch() from public,anon,authenticated;
grant usage on schema private to authenticated;
grant execute on function private.is_restaurant_owner_or_admin(uuid),private.is_restaurant_staff(uuid,text[]),private.staff_can_access_order(uuid,uuid,text[]) to authenticated;
grant execute on function private.is_public_active_branch(uuid,uuid) to anon,authenticated;
