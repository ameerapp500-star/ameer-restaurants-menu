
create table if not exists public.restaurant_loyalty_settings (
  restaurant_id uuid primary key references public.restaurants(id) on delete cascade,
  is_enabled boolean not null default false,
  points_per_1000 integer not null default 1 check (points_per_1000 between 1 and 100),
  updated_at timestamptz not null default now()
);
create table if not exists public.restaurant_loyalty_accounts (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  customer_phone text not null,
  customer_name text,
  points_balance bigint not null default 0 check (points_balance >= 0),
  lifetime_points bigint not null default 0 check (lifetime_points >= 0),
  last_earned_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (restaurant_id, customer_phone)
);
create table if not exists public.restaurant_loyalty_ledger (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  order_id uuid references public.restaurant_orders(id) on delete set null,
  customer_phone text not null,
  event_type text not null check (event_type in ('earn','reverse')),
  points_delta integer not null,
  description text,
  created_at timestamptz not null default now(),
  unique (order_id, event_type)
);

alter table public.restaurant_loyalty_settings enable row level security;
alter table public.restaurant_loyalty_accounts enable row level security;
alter table public.restaurant_loyalty_ledger enable row level security;

grant select, insert, update, delete on public.restaurant_loyalty_settings to authenticated;
grant select on public.restaurant_loyalty_accounts, public.restaurant_loyalty_ledger to authenticated;

drop policy if exists restaurant_loyalty_settings_owner_manage on public.restaurant_loyalty_settings;
create policy restaurant_loyalty_settings_owner_manage on public.restaurant_loyalty_settings
for all to authenticated
using (exists (select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin())
with check (exists (select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());

drop policy if exists restaurant_loyalty_accounts_owner_read on public.restaurant_loyalty_accounts;
create policy restaurant_loyalty_accounts_owner_read on public.restaurant_loyalty_accounts
for select to authenticated
using (exists (select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());

drop policy if exists restaurant_loyalty_ledger_owner_read on public.restaurant_loyalty_ledger;
create policy restaurant_loyalty_ledger_owner_read on public.restaurant_loyalty_ledger
for select to authenticated
using (exists (select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());

create or replace function private.apply_restaurant_loyalty_points()
returns trigger
language plpgsql
security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare
  v_enabled boolean:=false;
  v_rate integer:=1;
  v_phone text;
  v_points integer:=0;
  v_ledger_id uuid;
  v_earned integer:=0;
begin
  if new.status='completed' and old.status is distinct from 'completed' then
    select is_enabled,points_per_1000 into v_enabled,v_rate
    from public.restaurant_loyalty_settings where restaurant_id=new.restaurant_id;
    if coalesce(v_enabled,false) then
      v_phone:=regexp_replace(coalesce(new.customer_phone,''),'[^0-9]','','g');
      if length(v_phone)>=5 then
        v_points:=floor(greatest(0,new.total)/1000)::integer * greatest(1,coalesce(v_rate,1));
        if v_points>0 then
          insert into public.restaurant_loyalty_ledger(restaurant_id,order_id,customer_phone,event_type,points_delta,description)
          values(new.restaurant_id,new.id,v_phone,'earn',v_points,'نقاط مقابل طلب مكتمل')
          on conflict(order_id,event_type) do nothing
          returning id into v_ledger_id;
          if v_ledger_id is not null then
            insert into public.restaurant_loyalty_accounts(restaurant_id,customer_phone,customer_name,points_balance,lifetime_points,last_earned_at)
            values(new.restaurant_id,v_phone,nullif(trim(coalesce(new.customer_name,'')),''),v_points,v_points,now())
            on conflict(restaurant_id,customer_phone) do update
            set customer_name=coalesce(excluded.customer_name,public.restaurant_loyalty_accounts.customer_name),
                points_balance=public.restaurant_loyalty_accounts.points_balance+excluded.points_balance,
                lifetime_points=public.restaurant_loyalty_accounts.lifetime_points+excluded.lifetime_points,
                last_earned_at=now(),updated_at=now();
          end if;
        end if;
      end if;
    end if;
  elsif old.status='completed' and new.status='cancelled' then
    select points_delta,customer_phone into v_earned,v_phone
    from public.restaurant_loyalty_ledger where order_id=new.id and event_type='earn';
    if coalesce(v_earned,0)>0 then
      insert into public.restaurant_loyalty_ledger(restaurant_id,order_id,customer_phone,event_type,points_delta,description)
      values(new.restaurant_id,new.id,v_phone,'reverse',-v_earned,'عكس نقاط طلب ملغي')
      on conflict(order_id,event_type) do nothing
      returning id into v_ledger_id;
      if v_ledger_id is not null then
        update public.restaurant_loyalty_accounts
        set points_balance=greatest(0,points_balance-v_earned),updated_at=now()
        where restaurant_id=new.restaurant_id and customer_phone=v_phone;
      end if;
    end if;
  end if;
  return new;
end;
$function$;

drop trigger if exists restaurant_orders_loyalty_points_after_status on public.restaurant_orders;
create trigger restaurant_orders_loyalty_points_after_status
after update of status on public.restaurant_orders
for each row execute function private.apply_restaurant_loyalty_points();

revoke all on function private.apply_restaurant_loyalty_points() from public,anon,authenticated;

