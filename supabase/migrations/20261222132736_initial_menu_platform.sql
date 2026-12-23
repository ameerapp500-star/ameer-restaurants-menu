
begin;

create table public.restaurants (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(trim(name)) between 1 and 160),
  slug text not null unique check (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  owner_id uuid not null references auth.users(id) on delete restrict,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.restaurant_menus (
  restaurant_id uuid primary key references public.restaurants(id) on delete cascade,
  data jsonb not null default '{}'::jsonb,
  updated_at timestamptz not null default now()
);

create table public.restaurant_orders (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  order_code text not null check (order_code ~ '^[A-F0-9]{20}$'),
  customer_name text,
  customer_phone text,
  customer_address text,
  order_type text not null default 'delivery' check (order_type in ('delivery','pickup','dine_in')),
  items jsonb not null check (jsonb_typeof(items) = 'array'),
  total numeric(12,2) not null check (total >= 0),
  notes text,
  status text not null default 'pending' check (status in ('pending','confirmed','preparing','ready','completed','cancelled','unavailable')),
  eta_minutes integer check (eta_minutes is null or eta_minutes between 0 and 1440),
  is_replacement boolean not null default false,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.restaurant_reviews (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  rating smallint not null check (rating between 1 and 5),
  customer_name text not null,
  customer_phone text,
  comment text not null,
  is_approved boolean not null default false,
  created_at timestamptz not null default now()
);

create table public.restaurant_stats (
  restaurant_id uuid primary key references public.restaurants(id) on delete cascade,
  visits_count bigint not null default 0 check (visits_count >= 0),
  orders_count bigint not null default 0 check (orders_count >= 0),
  updated_at timestamptz not null default now()
);

create table public.site_issues (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  source text not null default 'customer',
  issue_type text not null default 'other',
  message text not null,
  page_url text,
  device_info text,
  status text not null default 'open' check (status in ('open','in_progress','resolved')),
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.subscriptions (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null unique references public.restaurants(id) on delete cascade,
  plan_type text not null default 'trial' check (plan_type in ('trial','basic','pro','premium')),
  status text not null default 'active' check (status in ('active','suspended','cancelled','expired')),
  expires_at timestamptz,
  trial_started_at timestamptz,
  trial_ends_at timestamptz,
  payment_status text not null default 'pending' check (payment_status in ('pending','paid','failed','refunded')),
  payment_method text not null default 'cash' check (payment_method in ('cash','master','zaincash','asiahawala','other')),
  payment_note text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table public.super_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

create index restaurants_slug_lookup_idx on public.restaurants(slug);
create index subscriptions_restaurant_lookup_idx on public.subscriptions(restaurant_id);
create index restaurant_orders_restaurant_created_idx on public.restaurant_orders(restaurant_id, created_at desc);
create index restaurant_orders_restaurant_code_created_idx on public.restaurant_orders(restaurant_id, order_code, created_at desc);
create index restaurant_reviews_public_lookup_idx on public.restaurant_reviews(restaurant_id, is_approved, created_at desc);
create index site_issues_restaurant_lookup_idx on public.site_issues(restaurant_id, created_at desc);

create or replace function public.is_super_admin()
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (select 1 from public.super_admins sa where sa.user_id = (select auth.uid()));
$$;

create or replace function public.get_public_restaurant_status(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select exists (
    select 1 from public.subscriptions s
    where s.restaurant_id = p_restaurant_id
      and s.status = 'active'
      and coalesce(case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end, s.expires_at) > now()
  );
$$;

create or replace function public.get_public_restaurant(p_slug text)
returns table (id uuid, slug text, name text)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select r.id, r.slug::text, r.name::text
  from public.restaurants r where r.slug = lower(trim(p_slug)) limit 1;
$$;

create or replace function public.get_public_popular_items(p_restaurant_id uuid)
returns table (item_id text, item_name text, rank_order integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  with expanded as (
    select nullif(e.item ->> 'id','') item_id,
           nullif(e.item ->> 'name','') item_name,
           greatest(1, least(case when coalesce(e.item ->> 'qty','') ~ '^[0-9]{1,6}$'
             then (e.item ->> 'qty')::integer else 1 end, 1000)) qty
    from public.restaurant_orders o
    cross join lateral jsonb_array_elements(case when jsonb_typeof(o.items)='array' then o.items else '[]'::jsonb end) e(item)
    where o.restaurant_id=p_restaurant_id and coalesce(o.status,'') <> 'cancelled'
  ), totals as (
    select item_id,item_name,sum(qty) total_qty from expanded
    where item_id is not null or item_name is not null group by item_id,item_name
  )
  select t.item_id,t.item_name,row_number() over(order by t.total_qty desc,t.item_name asc)::integer
  from totals t order by t.total_qty desc,t.item_name asc limit 100;
$$;

create or replace function public.get_public_order_status(p_restaurant_id uuid,p_order_code text)
returns table(order_code text,status text,eta_minutes integer)
language sql
stable
security definer
set search_path = public, pg_temp
as $$
  select o.order_code::text,o.status::text,o.eta_minutes::integer
  from public.restaurant_orders o
  where p_order_code ~ '^[A-F0-9]{20}$'
    and o.restaurant_id=p_restaurant_id and o.order_code=p_order_code
  order by o.created_at desc limit 1;
$$;

create or replace function public.get_super_admin_kpis()
returns table(total_restaurants bigint,active_subscriptions bigint,expiring_soon bigint,total_visits bigint)
language plpgsql
stable
security definer
set search_path = public, pg_temp
as $$
begin
  if not public.is_super_admin() then raise exception 'Not authorized to read platform KPIs.'; end if;
  return query
  select (select count(*)::bigint from public.restaurants),
         (select count(*)::bigint from public.subscriptions s where s.status='active'
           and coalesce(case when s.plan_type='trial' then s.trial_ends_at else s.expires_at end,s.expires_at)>now()),
         (select count(*)::bigint from public.subscriptions s where s.status='active'
           and coalesce(case when s.plan_type='trial' then s.trial_ends_at else s.expires_at end,s.expires_at)>now()
           and coalesce(case when s.plan_type='trial' then s.trial_ends_at else s.expires_at end,s.expires_at)<=now()+interval '7 days'),
         coalesce((select sum(st.visits_count)::bigint from public.restaurant_stats st),0::bigint);
end;
$$;

alter table public.restaurants enable row level security;
alter table public.restaurant_menus enable row level security;
alter table public.restaurant_orders enable row level security;
alter table public.restaurant_reviews enable row level security;
alter table public.restaurant_stats enable row level security;
alter table public.site_issues enable row level security;
alter table public.subscriptions enable row level security;
alter table public.super_admins enable row level security;

create policy super_admins_self_read on public.super_admins for select to authenticated using (user_id=(select auth.uid()));

create policy restaurants_owner_select on public.restaurants for select to authenticated using (owner_id=(select auth.uid()) or public.is_super_admin());
create policy restaurants_owner_update on public.restaurants for update to authenticated using (owner_id=(select auth.uid()) or public.is_super_admin()) with check (owner_id=(select auth.uid()) or public.is_super_admin());
create policy restaurants_superadmin_insert on public.restaurants for insert to authenticated with check (public.is_super_admin());
create policy restaurants_superadmin_delete on public.restaurants for delete to authenticated using (public.is_super_admin());

create policy restaurant_menus_public_select on public.restaurant_menus for select to anon,authenticated using (true);
create policy restaurant_menus_owner_insert on public.restaurant_menus for insert to authenticated with check (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());
create policy restaurant_menus_owner_update on public.restaurant_menus for update to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin())
  with check (exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());
create policy restaurant_menus_owner_delete on public.restaurant_menus for delete to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());

create policy restaurant_orders_customer_insert on public.restaurant_orders for insert to anon,authenticated with check (
  status='pending' and order_code ~ '^[A-F0-9]{20}$' and order_type in ('delivery','pickup','dine_in')
  and total>=0 and length(coalesce(customer_name,''))<=120 and length(coalesce(customer_phone,''))<=40
  and length(coalesce(customer_address,''))<=500 and length(coalesce(notes,''))<=1000
  and jsonb_typeof(items)='array' and jsonb_array_length(items) between 1 and 100
  and (order_type<>'delivery' or (length(trim(coalesce(customer_name,''))) between 1 and 120
    and length(trim(coalesce(customer_phone,''))) between 5 and 40 and length(trim(coalesce(customer_address,''))) between 1 and 500))
  and public.get_public_restaurant_status(restaurant_id));
create policy restaurant_orders_owner_select on public.restaurant_orders for select to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());
create policy restaurant_orders_owner_update on public.restaurant_orders for update to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin())
  with check (exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());
create policy restaurant_orders_owner_delete on public.restaurant_orders for delete to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());

create policy restaurant_reviews_public_insert on public.restaurant_reviews for insert to anon,authenticated with check (
  rating between 1 and 5 and coalesce(is_approved,false)=false
  and length(trim(coalesce(customer_name,''))) between 1 and 120
  and length(coalesce(customer_phone,''))<=40 and length(trim(coalesce(comment,''))) between 1 and 2000);
create policy restaurant_reviews_public_select on public.restaurant_reviews for select to anon,authenticated using (is_approved=true);
create policy restaurant_reviews_owner_manage on public.restaurant_reviews for all to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin())
  with check (exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());

create policy restaurant_stats_owner_select on public.restaurant_stats for select to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());
create policy restaurant_stats_superadmin_manage on public.restaurant_stats for all to authenticated using (public.is_super_admin()) with check (public.is_super_admin());

create policy site_issues_public_insert on public.site_issues for insert to anon,authenticated with check (
  status='open' and length(trim(coalesce(message,''))) between 1 and 1000
  and length(coalesce(source,''))<=20 and length(coalesce(issue_type,''))<=50
  and length(coalesce(page_url,''))<=500 and length(coalesce(device_info,''))<=300);
create policy site_issues_owner_manage on public.site_issues for all to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin())
  with check (exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());

create policy subscriptions_owner_select on public.subscriptions for select to authenticated using (
  exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin());
create policy subscriptions_superadmin_manage on public.subscriptions for all to authenticated using (public.is_super_admin()) with check (public.is_super_admin());

grant usage on schema public to anon,authenticated;
grant select on public.restaurant_menus,public.restaurant_reviews to anon,authenticated;
grant insert on public.restaurant_orders,public.restaurant_reviews,public.site_issues to anon,authenticated;
grant select,insert,update,delete on public.restaurant_menus,public.restaurant_orders,public.restaurant_reviews,public.site_issues to authenticated;
grant select,update,insert,delete on public.restaurants,public.subscriptions,public.restaurant_stats to authenticated;
grant select on public.super_admins to authenticated;
grant execute on function public.get_public_restaurant(text) to anon,authenticated;
grant execute on function public.get_public_restaurant_status(uuid) to anon,authenticated;
grant execute on function public.get_public_popular_items(uuid) to anon,authenticated;
grant execute on function public.get_public_order_status(uuid,text) to anon,authenticated;
grant execute on function public.is_super_admin() to authenticated;
grant execute on function public.get_super_admin_kpis() to authenticated;
revoke all on function public.is_super_admin() from public,anon;
revoke all on function public.get_super_admin_kpis() from public,anon,authenticated;
grant execute on function public.get_super_admin_kpis() to authenticated;

insert into storage.buckets(id,name,public,file_size_limit,allowed_mime_types)
values ('menu-media','menu-media',true,15728640,array['image/jpeg','image/png','image/webp'])
on conflict (id) do update set public=true,file_size_limit=15728640,allowed_mime_types=array['image/jpeg','image/png','image/webp'];

drop policy if exists menu_media_public_read on storage.objects;
drop policy if exists menu_media_owner_upload on storage.objects;
drop policy if exists menu_media_owner_update on storage.objects;
drop policy if exists menu_media_owner_delete on storage.objects;
create policy menu_media_public_read on storage.objects for select to anon,authenticated using (bucket_id='menu-media');
create policy menu_media_owner_upload on storage.objects for insert to authenticated with check (
  bucket_id='menu-media' and (public.is_super_admin() or exists (
    select 1 from public.restaurants r where r.slug=(storage.foldername(name))[2] and r.owner_id=(select auth.uid())
  )));
create policy menu_media_owner_update on storage.objects for update to authenticated using (
  bucket_id='menu-media' and (public.is_super_admin() or exists (
    select 1 from public.restaurants r where r.slug=(storage.foldername(name))[2] and r.owner_id=(select auth.uid())
  ))) with check (
  bucket_id='menu-media' and (public.is_super_admin() or exists (
    select 1 from public.restaurants r where r.slug=(storage.foldername(name))[2] and r.owner_id=(select auth.uid())
  )));
create policy menu_media_owner_delete on storage.objects for delete to authenticated using (
  bucket_id='menu-media' and (public.is_super_admin() or exists (
    select 1 from public.restaurants r where r.slug=(storage.foldername(name))[2] and r.owner_id=(select auth.uid())
  )));

commit;

