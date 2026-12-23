
create table if not exists public.restaurant_branches (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  name text not null check (length(trim(name)) between 2 and 100),
  slug text not null check (slug ~ '^[a-z0-9-]{2,60}$'),
  phone text,
  address text,
  whatsapp text,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (restaurant_id, slug),
  unique (restaurant_id, id)
);

create table if not exists public.restaurant_staff (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  branch_id uuid,
  role text not null default 'order_manager' check (role in ('manager','order_manager','menu_editor')),
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  unique (restaurant_id, user_id),
  foreign key (restaurant_id, branch_id) references public.restaurant_branches(restaurant_id,id) on delete set null
);

create table if not exists public.restaurant_offers (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  title text not null check (length(trim(title)) between 2 and 100),
  description text,
  discount_type text not null check (discount_type in ('percent','fixed')),
  discount_value numeric(12,2) not null check (discount_value > 0),
  applies_to text not null default 'all' check (applies_to in ('all','category','items')),
  target_ids text[] not null default '{}',
  starts_at timestamptz,
  ends_at timestamptz,
  is_active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  check (discount_type <> 'percent' or discount_value <= 90),
  check (ends_at is null or starts_at is null or ends_at > starts_at)
);

alter table public.restaurant_orders
  add column if not exists branch_id uuid;

do $$
begin
  if not exists (select 1 from pg_constraint where conname='restaurant_orders_branch_fk') then
    alter table public.restaurant_orders add constraint restaurant_orders_branch_fk
      foreign key (restaurant_id, branch_id) references public.restaurant_branches(restaurant_id,id) on delete set null;
  end if;
end $$;

insert into public.restaurant_branches (restaurant_id,name,slug)
select r.id, 'الفرع الرئيسي', 'main'
from public.restaurants r
where not exists (select 1 from public.restaurant_branches b where b.restaurant_id=r.id);

create or replace function private.restaurant_plan_resource_limits(p_restaurant_id uuid)
returns table(plan_type text, max_staff integer, max_branches integer, max_active_offers integer)
language sql stable security definer set search_path=pg_catalog,public
as $$
 select coalesce(s.plan_type,'trial'),
   case coalesce(s.plan_type,'trial') when 'premium' then 15 when 'pro' then 5 else 1 end,
   case coalesce(s.plan_type,'trial') when 'premium' then 5 else 1 end,
   case coalesce(s.plan_type,'trial') when 'premium' then null when 'pro' then 20 else 0 end
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id
 where r.id=p_restaurant_id;
$$;

create or replace function private.is_restaurant_owner_or_admin(p_restaurant_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public
as $$
 select exists(select 1 from public.restaurants r where r.id=p_restaurant_id and r.owner_id=(select auth.uid()))
   or public.is_super_admin();
$$;

create or replace function private.is_restaurant_staff(p_restaurant_id uuid,p_roles text[] default null)
returns boolean language sql stable security definer set search_path=pg_catalog,public
as $$
 select exists(
   select 1 from public.restaurant_staff s
   where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active
     and (p_roles is null or s.role=any(p_roles))
 );
$$;

create or replace function private.enforce_restaurant_resource_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private
as $$
declare v_owner uuid; v_limit integer; v_count integer; v_active boolean;
begin
  if tg_table_name='restaurant_branches' then
    select r.owner_id into v_owner from public.restaurants r where r.id=new.restaurant_id;
    if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة الفروع'; end if;
    if new.is_active then
      select l.max_branches into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id) l;
      select count(*)::integer into v_count from public.restaurant_branches b where b.restaurant_id=new.restaurant_id and b.is_active and (tg_op<>'UPDATE' or b.id<>new.id);
      if v_count >= v_limit then raise exception 'وصلت حد الفروع في باقتك: الحد %',v_limit; end if;
    end if;
  elsif tg_table_name='restaurant_staff' then
    select r.owner_id into v_owner from public.restaurants r where r.id=new.restaurant_id;
    if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة الموظفين'; end if;
    if new.is_active then
      select l.max_staff into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id) l;
      select count(*)::integer into v_count from public.restaurant_staff s where s.restaurant_id=new.restaurant_id and s.is_active and (tg_op<>'UPDATE' or s.id<>new.id);
      if v_count >= v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit; end if;
    end if;
  elsif tg_table_name='restaurant_offers' then
    select r.owner_id into v_owner from public.restaurants r where r.id=new.restaurant_id;
    if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة العروض'; end if;
    if new.is_active then
      select l.max_active_offers into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id) l;
      if v_limit=0 then raise exception 'العروض متاحة ابتداءً من باقة Pro'; end if;
      if v_limit is not null then
        select count(*)::integer into v_count from public.restaurant_offers o where o.restaurant_id=new.restaurant_id and o.is_active and (tg_op<>'UPDATE' or o.id<>new.id);
        if v_count >= v_limit then raise exception 'وصلت الحد الأقصى للعروض النشطة: %',v_limit; end if;
      end if;
    end if;
  end if;
  new.updated_at=now();
  return new;
end;
$$;

drop trigger if exists restaurant_branches_plan_limit on public.restaurant_branches;
create trigger restaurant_branches_plan_limit before insert or update on public.restaurant_branches
for each row execute function private.enforce_restaurant_resource_limits();
drop trigger if exists restaurant_staff_plan_limit on public.restaurant_staff;
create trigger restaurant_staff_plan_limit before insert or update on public.restaurant_staff
for each row execute function private.enforce_restaurant_resource_limits();
drop trigger if exists restaurant_offers_plan_limit on public.restaurant_offers;
create trigger restaurant_offers_plan_limit before insert or update on public.restaurant_offers
for each row execute function private.enforce_restaurant_resource_limits();

alter table public.restaurant_branches enable row level security;
alter table public.restaurant_staff enable row level security;
alter table public.restaurant_offers enable row level security;

drop policy if exists restaurant_branches_owner_manage on public.restaurant_branches;
create policy restaurant_branches_owner_manage on public.restaurant_branches for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id))
with check (private.is_restaurant_owner_or_admin(restaurant_id));

drop policy if exists restaurant_staff_owner_manage on public.restaurant_staff;
create policy restaurant_staff_owner_manage on public.restaurant_staff for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id))
with check (private.is_restaurant_owner_or_admin(restaurant_id));

drop policy if exists restaurant_offers_owner_manage on public.restaurant_offers;
create policy restaurant_offers_owner_manage on public.restaurant_offers for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id))
with check (private.is_restaurant_owner_or_admin(restaurant_id));

grant select,insert,update,delete on public.restaurant_branches,public.restaurant_staff,public.restaurant_offers to authenticated;
revoke all on function private.restaurant_plan_resource_limits(uuid) from public,anon,authenticated;
revoke all on function private.is_restaurant_owner_or_admin(uuid) from public,anon,authenticated;
revoke all on function private.is_restaurant_staff(uuid,text[]) from public,anon,authenticated;
revoke all on function private.enforce_restaurant_resource_limits() from public,anon,authenticated;

create or replace function public.get_public_restaurant_branches(p_restaurant_id uuid)
returns table(id uuid,name text,phone text,address text,whatsapp text)
language sql stable security definer set search_path=pg_catalog,public
as $$
 select b.id,b.name,b.phone,b.address,b.whatsapp
 from public.restaurant_branches b
 where b.restaurant_id=p_restaurant_id and b.is_active
   and public.get_public_restaurant_status(p_restaurant_id)
 order by b.created_at,b.name;
$$;
create or replace function public.get_public_restaurant_offers(p_restaurant_id uuid)
returns table(id uuid,title text,description text,discount_type text,discount_value numeric,applies_to text,target_ids text[],starts_at timestamptz,ends_at timestamptz)
language sql stable security definer set search_path=pg_catalog,public
as $$
 select o.id,o.title,o.description,o.discount_type,o.discount_value,o.applies_to,o.target_ids,o.starts_at,o.ends_at
 from public.restaurant_offers o
 where o.restaurant_id=p_restaurant_id and o.is_active
   and (o.starts_at is null or o.starts_at<=now()) and (o.ends_at is null or o.ends_at>now())
   and public.get_public_restaurant_status(p_restaurant_id)
 order by o.created_at desc;
$$;
revoke all on function public.get_public_restaurant_branches(uuid) from public;
revoke all on function public.get_public_restaurant_offers(uuid) from public;
grant execute on function public.get_public_restaurant_branches(uuid),public.get_public_restaurant_offers(uuid) to anon,authenticated;

create index if not exists restaurant_branches_restaurant_active_idx on public.restaurant_branches(restaurant_id,is_active);
create index if not exists restaurant_staff_user_restaurant_idx on public.restaurant_staff(user_id,restaurant_id) where is_active;
create index if not exists restaurant_offers_public_idx on public.restaurant_offers(restaurant_id,is_active,starts_at,ends_at);
create index if not exists restaurant_orders_branch_created_idx on public.restaurant_orders(restaurant_id,branch_id,created_at desc);

