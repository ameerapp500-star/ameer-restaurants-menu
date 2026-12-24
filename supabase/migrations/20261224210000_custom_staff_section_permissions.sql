-- Custom section-level permissions for restaurant staff.
-- Existing roles remain the default template until an owner saves an override.

create table if not exists public.restaurant_staff_permissions (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  staff_id uuid primary key references public.restaurant_staff(id) on delete cascade,
  allowed_sections text[] not null default '{}',
  updated_by uuid references auth.users(id) on delete set null,
  updated_at timestamptz not null default now(),
  constraint restaurant_staff_permissions_allowed_sections_check check (
    allowed_sections <@ array[
      't-orders','t-kitchen','t-issues','t-reviews','t-reports',
      't-media','t-site-theme','t-colors','t-tpl','t-cats','t-items',
      't-delivery','t-offers','t-coupons','t-loyalty','t-panel-theme','t-seasonal'
    ]::text[]
  )
);

create index if not exists restaurant_staff_permissions_restaurant_idx
  on public.restaurant_staff_permissions(restaurant_id);

alter table public.restaurant_staff_permissions enable row level security;

drop policy if exists restaurant_staff_permissions_owner_all on public.restaurant_staff_permissions;
create policy restaurant_staff_permissions_owner_all
on public.restaurant_staff_permissions
for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id))
with check (private.is_restaurant_owner_or_admin(restaurant_id));

drop policy if exists restaurant_staff_permissions_staff_read_own on public.restaurant_staff_permissions;
create policy restaurant_staff_permissions_staff_read_own
on public.restaurant_staff_permissions
for select to authenticated
using (
  exists (
    select 1 from public.restaurant_staff s
    where s.id = restaurant_staff_permissions.staff_id
      and s.restaurant_id = restaurant_staff_permissions.restaurant_id
      and s.user_id = (select auth.uid())
      and s.is_active
  )
);

create or replace function private.staff_default_sections(p_role text)
returns text[]
language sql
immutable
set search_path = pg_catalog
as $$
  select case p_role
    when 'manager' then array['t-orders','t-kitchen','t-reports','t-items','t-cats','t-media','t-colors']::text[]
    when 'order_manager' then array['t-orders']::text[]
    when 'menu_editor' then array['t-items','t-cats','t-media','t-colors']::text[]
    else array[]::text[]
  end;
$$;

create or replace function private.staff_has_section_permission(
  p_restaurant_id uuid,
  p_section_key text
)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select exists (
    select 1
    from public.restaurant_staff s
    left join public.restaurant_staff_permissions sp
      on sp.staff_id = s.id and sp.restaurant_id = s.restaurant_id
    where s.restaurant_id = p_restaurant_id
      and s.user_id = (select auth.uid())
      and s.is_active
      and p_section_key = any(coalesce(sp.allowed_sections, private.staff_default_sections(s.role)))
  );
$$;

create or replace function private.staff_has_any_section_permission(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select exists (
    select 1
    from public.restaurant_staff s
    left join public.restaurant_staff_permissions sp
      on sp.staff_id = s.id and sp.restaurant_id = s.restaurant_id
    where s.restaurant_id = p_restaurant_id
      and s.user_id = (select auth.uid())
      and s.is_active
      and cardinality(coalesce(sp.allowed_sections, private.staff_default_sections(s.role))) > 0
  );
$$;

create or replace function private.staff_has_menu_permission(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select
    private.staff_has_section_permission(p_restaurant_id, 't-items')
    or private.staff_has_section_permission(p_restaurant_id, 't-cats')
    or private.staff_has_section_permission(p_restaurant_id, 't-media')
    or private.staff_has_section_permission(p_restaurant_id, 't-colors')
    or private.staff_has_section_permission(p_restaurant_id, 't-site-theme')
    or private.staff_has_section_permission(p_restaurant_id, 't-tpl');
$$;

create or replace function private.staff_can_access_order(
  p_restaurant_id uuid,
  p_branch_id uuid,
  p_roles text[]
)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select exists (
    select 1
    from public.restaurant_staff s
    where s.restaurant_id = p_restaurant_id
      and s.user_id = (select auth.uid())
      and s.is_active
      and s.role = any(p_roles)
      and (s.branch_id is null or s.branch_id is not distinct from p_branch_id)
      and (
        private.staff_has_section_permission(p_restaurant_id, 't-orders')
        or private.staff_has_section_permission(p_restaurant_id, 't-reports')
      )
  );
$$;

create or replace function private.staff_can_manage_order(
  p_restaurant_id uuid,
  p_branch_id uuid,
  p_roles text[]
)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select exists (
    select 1
    from public.restaurant_staff s
    where s.restaurant_id = p_restaurant_id
      and s.user_id = (select auth.uid())
      and s.is_active
      and s.role = any(p_roles)
      and (s.branch_id is null or s.branch_id is not distinct from p_branch_id)
      and private.staff_has_section_permission(p_restaurant_id, 't-orders')
  );
$$;

-- Orders: report-only staff may read, but only staff granted Orders can mutate.
drop policy if exists restaurant_orders_owner_select on public.restaurant_orders;
create policy restaurant_orders_owner_select
on public.restaurant_orders for select to authenticated
using (
  exists (select 1 from public.restaurants r where r.id=restaurant_orders.restaurant_id and r.owner_id=(select auth.uid()))
  or public.is_super_admin()
  or private.staff_can_access_order(restaurant_id, branch_id, array['manager','order_manager','menu_editor'])
);

drop policy if exists restaurant_orders_owner_update on public.restaurant_orders;
create policy restaurant_orders_owner_update
on public.restaurant_orders for update to authenticated
using (
  exists (select 1 from public.restaurants r where r.id=restaurant_orders.restaurant_id and r.owner_id=(select auth.uid()))
  or public.is_super_admin()
  or private.staff_can_manage_order(restaurant_id, branch_id, array['manager','order_manager'])
)
with check (
  exists (select 1 from public.restaurants r where r.id=restaurant_orders.restaurant_id and r.owner_id=(select auth.uid()))
  or public.is_super_admin()
  or private.staff_can_manage_order(restaurant_id, branch_id, array['manager','order_manager'])
);

drop policy if exists restaurant_orders_owner_delete on public.restaurant_orders;
create policy restaurant_orders_owner_delete
on public.restaurant_orders for delete to authenticated
using (
  exists (select 1 from public.restaurants r where r.id=restaurant_orders.restaurant_id and r.owner_id=(select auth.uid()))
  or public.is_super_admin()
  or private.staff_can_manage_order(restaurant_id, branch_id, array['manager','order_manager','menu_editor'])
);


-- Media upload/update/delete is granted only by the dedicated media section.
drop policy if exists menu_media_owner_upload on storage.objects;
create policy menu_media_owner_upload on storage.objects for insert to authenticated
with check (
  bucket_id='menu-media'
  and (
    public.is_super_admin()
    or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(name))[2] and r.owner_id=(select auth.uid()))
    or exists(
      select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id
      where r.slug=(storage.foldername(name))[2] and s.user_id=(select auth.uid()) and s.is_active
        and private.staff_has_section_permission(r.id,'t-media')
    )
  )
);

drop policy if exists menu_media_owner_update on storage.objects;
create policy menu_media_owner_update on storage.objects for update to authenticated
using (
  bucket_id='menu-media'
  and (
    public.is_super_admin()
    or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(name))[2] and r.owner_id=(select auth.uid()))
    or exists(
      select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id
      where r.slug=(storage.foldername(name))[2] and s.user_id=(select auth.uid()) and s.is_active
        and private.staff_has_section_permission(r.id,'t-media')
    )
  )
)
with check (
  bucket_id='menu-media'
  and (
    public.is_super_admin()
    or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(name))[2] and r.owner_id=(select auth.uid()))
    or exists(
      select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id
      where r.slug=(storage.foldername(name))[2] and s.user_id=(select auth.uid()) and s.is_active
        and private.staff_has_section_permission(r.id,'t-media')
    )
  )
);

drop policy if exists menu_media_owner_delete on storage.objects;
create policy menu_media_owner_delete on storage.objects for delete to authenticated
using (
  bucket_id='menu-media'
  and (
    public.is_super_admin()
    or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(name))[2] and r.owner_id=(select auth.uid()))
    or exists(
      select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id
      where r.slug=(storage.foldername(name))[2] and s.user_id=(select auth.uid()) and s.is_active
        and private.staff_has_section_permission(r.id,'t-media')
    )
  )
);

revoke all on table public.restaurant_staff_permissions from anon, authenticated;

-- The menu is a single JSON document, so any menu-related permission grants
-- access to that document; owner-only sections remain outside this allow-list.
drop policy if exists restaurant_menus_owner_insert on public.restaurant_menus;
create policy restaurant_menus_owner_insert
on public.restaurant_menus for insert to authenticated
with check (
  exists (select 1 from public.restaurants r where r.id=restaurant_menus.restaurant_id and r.owner_id=(select auth.uid()))
  or public.is_super_admin()
  or private.staff_has_menu_permission(restaurant_id)
);

drop policy if exists restaurant_menus_owner_select on public.restaurant_menus;
create policy restaurant_menus_owner_select
on public.restaurant_menus for select to authenticated
using (
  exists (select 1 from public.restaurants r where r.id=restaurant_menus.restaurant_id and r.owner_id=(select auth.uid()))
  or public.is_super_admin()
  or private.staff_has_menu_permission(restaurant_id)
);

drop policy if exists restaurant_menus_owner_update on public.restaurant_menus;
create policy restaurant_menus_owner_update
on public.restaurant_menus for update to authenticated
using (
  exists (select 1 from public.restaurants r where r.id=restaurant_menus.restaurant_id and r.owner_id=(select auth.uid()))
  or public.is_super_admin()
  or private.staff_has_menu_permission(restaurant_id)
)
with check (
  exists (select 1 from public.restaurants r where r.id=restaurant_menus.restaurant_id and r.owner_id=(select auth.uid()))
  or public.is_super_admin()
  or private.staff_has_menu_permission(restaurant_id)
);


-- Delegate operational datasets only when the matching section is explicitly granted.
drop policy if exists restaurant_offers_owner_manage on public.restaurant_offers;
create policy restaurant_offers_owner_manage on public.restaurant_offers for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-offers'))
with check (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-offers'));

drop policy if exists restaurant_coupons_owner_manage on public.restaurant_coupons;
create policy restaurant_coupons_owner_manage on public.restaurant_coupons for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-coupons'))
with check (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-coupons'));

drop policy if exists restaurant_delivery_zones_owner_manage on public.restaurant_delivery_zones;
create policy restaurant_delivery_zones_owner_manage on public.restaurant_delivery_zones for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-delivery'))
with check (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-delivery'));

drop policy if exists restaurant_loyalty_settings_owner_manage on public.restaurant_loyalty_settings;
create policy restaurant_loyalty_settings_owner_manage on public.restaurant_loyalty_settings for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-loyalty'))
with check (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-loyalty'));

drop policy if exists restaurant_loyalty_accounts_owner_read on public.restaurant_loyalty_accounts;
create policy restaurant_loyalty_accounts_owner_read on public.restaurant_loyalty_accounts for select to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-loyalty'));

drop policy if exists restaurant_loyalty_ledger_owner_read on public.restaurant_loyalty_ledger;
create policy restaurant_loyalty_ledger_owner_read on public.restaurant_loyalty_ledger for select to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-loyalty'));

drop policy if exists restaurant_reviews_owner_manage on public.restaurant_reviews;
create policy restaurant_reviews_owner_manage on public.restaurant_reviews for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-reviews'))
with check (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-reviews'));

drop policy if exists site_issues_owner_manage on public.site_issues;
create policy site_issues_owner_manage on public.site_issues for all to authenticated
using (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-issues'))
with check (private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_section_permission(restaurant_id,'t-issues'));

-- Staff may resolve the restaurant record only if at least one section is granted.
drop policy if exists restaurants_owner_select on public.restaurants;
create policy restaurants_owner_select
on public.restaurants for select to authenticated
using (
  owner_id=(select auth.uid())
  or public.is_super_admin()
  or private.staff_has_any_section_permission(id)
);

create or replace function public.get_restaurant_staff_permission_matrix(p_restaurant_id uuid)
returns table(staff_id uuid, allowed_sections text[], is_custom boolean)
language plpgsql
stable
security definer
set search_path = pg_catalog, public, private
as $$
begin
  if not private.is_restaurant_owner_or_admin(p_restaurant_id) then
    raise exception 'عرض صلاحيات الموظفين متاح لصاحب المطعم فقط';
  end if;
  return query
  select s.id,
    coalesce(sp.allowed_sections, private.staff_default_sections(s.role)),
    sp.staff_id is not null
  from public.restaurant_staff s
  left join public.restaurant_staff_permissions sp
    on sp.staff_id=s.id and sp.restaurant_id=s.restaurant_id
  where s.restaurant_id=p_restaurant_id
  order by s.created_at;
end;
$$;

create or replace function public.get_my_restaurant_staff_permissions(p_restaurant_id uuid)
returns text[]
language plpgsql
stable
security definer
set search_path = pg_catalog, public, private
as $$
declare v_sections text[];
begin
  if auth.uid() is null then raise exception 'يلزم تسجيل الدخول'; end if;
  select coalesce(sp.allowed_sections, private.staff_default_sections(s.role))
    into v_sections
  from public.restaurant_staff s
  left join public.restaurant_staff_permissions sp
    on sp.staff_id=s.id and sp.restaurant_id=s.restaurant_id
  where s.restaurant_id=p_restaurant_id
    and s.user_id=(select auth.uid())
    and s.is_active;
  if not found then raise exception 'لا توجد عضوية موظف فعالة لهذا المطعم'; end if;
  return coalesce(v_sections, array[]::text[]);
end;
$$;

create or replace function public.set_restaurant_staff_permissions(
  p_staff_id uuid,
  p_allowed_sections text[]
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_restaurant_id uuid;
  v_allowed text[] := coalesce(p_allowed_sections, array[]::text[]);
  v_valid text[] := array[
  't-orders','t-kitchen','t-issues','t-reviews','t-reports',
  't-media','t-site-theme','t-colors','t-tpl','t-cats','t-items',
  't-delivery','t-offers','t-coupons','t-loyalty','t-panel-theme','t-seasonal'
]::text[];
begin
  select restaurant_id into v_restaurant_id
  from public.restaurant_staff
  where id=p_staff_id and is_active
  for update;
  if not found then raise exception 'الموظف غير موجود أو غير فعال'; end if;
  if not private.is_restaurant_owner_or_admin(v_restaurant_id)
     or (select auth.uid()) is null then
    raise exception 'تعديل الصلاحيات متاح لصاحب المطعم فقط';
  end if;
  if exists(select 1 from unnest(v_allowed) x where not (x = any(v_valid))) then
    raise exception 'تحتوي القائمة على قسم غير قابل للتفويض';
  end if;
  insert into public.restaurant_staff_permissions(
    restaurant_id,staff_id,allowed_sections,updated_by,updated_at
  ) values (
    v_restaurant_id,p_staff_id,coalesce((select array_agg(distinct x order by x) from unnest(v_allowed) x), array[]::text[]),
    (select auth.uid()),now()
  )
  on conflict(staff_id) do update
    set allowed_sections=excluded.allowed_sections,
        updated_by=excluded.updated_by,
        updated_at=now();
end;
$$;

revoke all on function public.get_restaurant_staff_permission_matrix(uuid) from public;
revoke all on function public.get_my_restaurant_staff_permissions(uuid) from public;
revoke all on function public.set_restaurant_staff_permissions(uuid,text[]) from public;
grant execute on function public.get_restaurant_staff_permission_matrix(uuid) to authenticated;
grant execute on function public.get_my_restaurant_staff_permissions(uuid) to authenticated;
grant execute on function public.set_restaurant_staff_permissions(uuid,text[]) to authenticated;
