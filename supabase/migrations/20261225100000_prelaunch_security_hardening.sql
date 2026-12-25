-- Pre-launch security hardening: subscription enforcement, private reviews, staff access.
-- This file is a migration artifact only. It must be reviewed and explicitly approved
-- before it is applied to any Supabase project.

create or replace function private.restaurant_subscription_is_active(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = ''
as $function$
  select exists (
    select 1
    from public.subscriptions s
    where s.restaurant_id = p_restaurant_id
      and s.status = 'active'
      and (
        (
          coalesce(s.plan_type, 'trial') = 'trial'
          and coalesce(s.trial_ends_at, s.expires_at) > pg_catalog.now()
        )
        or (
          coalesce(s.plan_type, 'trial') <> 'trial'
          and s.payment_status = 'paid'
          and s.expires_at > pg_catalog.now()
        )
      )
  );
$function$;

revoke all on function private.restaurant_subscription_is_active(uuid) from public, anon, authenticated;

-- Staff access must expire with the restaurant subscription even when requests
-- bypass the browser UI and call the Data API directly.
create or replace function private.staff_has_section_permission(
  p_restaurant_id uuid,
  p_section_key text
)
returns boolean
language sql
stable
security definer
set search_path = 'pg_catalog', 'public', 'private'
as $function$
  select private.restaurant_subscription_is_active(p_restaurant_id)
    and exists (
      select 1
      from public.restaurant_staff s
      left join public.restaurant_staff_permissions sp
        on sp.staff_id = s.id and sp.restaurant_id = s.restaurant_id
      where s.restaurant_id = p_restaurant_id
        and s.user_id = (select auth.uid())
        and s.is_active
        and p_section_key = any(coalesce(sp.allowed_sections, private.staff_default_sections(s.role)))
    );
$function$;

create or replace function private.staff_has_any_section_permission(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = 'pg_catalog', 'public', 'private'
as $function$
  select private.restaurant_subscription_is_active(p_restaurant_id)
    and exists (
      select 1
      from public.restaurant_staff s
      left join public.restaurant_staff_permissions sp
        on sp.staff_id = s.id and sp.restaurant_id = s.restaurant_id
      where s.restaurant_id = p_restaurant_id
        and s.user_id = (select auth.uid())
        and s.is_active
        and cardinality(coalesce(sp.allowed_sections, private.staff_default_sections(s.role))) > 0
    );
$function$;

-- Access-discovery RPCs must also fail closed for staff after expiry. Owners and
-- platform administrators retain their separate subscription-management access.
create or replace function public.get_restaurant_access(p_restaurant_id uuid)
returns text
language plpgsql
stable
security definer
set search_path = 'pg_catalog', 'public', 'private'
as $function$
declare
  v_owner uuid;
  v_role text;
begin
  select r.owner_id into v_owner
  from public.restaurants r
  where r.id = p_restaurant_id;

  if not found then return null; end if;
  if v_owner = (select auth.uid()) then return 'owner'; end if;
  if public.is_super_admin() then return 'super_admin'; end if;
  if not private.restaurant_subscription_is_active(p_restaurant_id) then return null; end if;

  select s.role into v_role
  from public.restaurant_staff s
  where s.restaurant_id = p_restaurant_id
    and s.user_id = (select auth.uid())
    and s.is_active;

  return v_role;
end;
$function$;

create or replace function public.get_my_restaurant_staff_permissions(p_restaurant_id uuid)
returns text[]
language plpgsql
stable
security definer
set search_path = 'pg_catalog', 'public', 'private'
as $function$
declare
  v_sections text[];
begin
  if auth.uid() is null then
    raise exception 'يلزم تسجيل الدخول';
  end if;
  if not private.restaurant_subscription_is_active(p_restaurant_id) then
    raise exception 'اشتراك المطعم غير فعال؛ لا يمكن تحميل صلاحيات الموظفين';
  end if;

  select coalesce(sp.allowed_sections, private.staff_default_sections(s.role))
    into v_sections
  from public.restaurant_staff s
  left join public.restaurant_staff_permissions sp
    on sp.staff_id = s.id and sp.restaurant_id = s.restaurant_id
  where s.restaurant_id = p_restaurant_id
    and s.user_id = (select auth.uid())
    and s.is_active;

  if not found then
    raise exception 'لا توجد عضوية موظف فعالة لهذا المطعم';
  end if;
  return coalesce(v_sections, array[]::text[]);
end;
$function$;

create or replace function public.get_restaurant_staff_permission_matrix(p_restaurant_id uuid)
returns table(staff_id uuid, allowed_sections text[], is_custom boolean)
language plpgsql
stable
security definer
set search_path = 'pg_catalog', 'public', 'private'
as $function$
begin
  if not private.is_restaurant_owner_or_admin(p_restaurant_id) then
    raise exception 'عرض صلاحيات الموظفين متاح لصاحب المطعم فقط';
  end if;
  if not public.is_super_admin() and not private.restaurant_subscription_is_active(p_restaurant_id) then
    raise exception 'اشتراك المطعم غير فعال؛ لا يمكن إدارة صلاحيات الموظفين';
  end if;

  return query
  select
    s.id,
    coalesce(sp.allowed_sections, private.staff_default_sections(s.role)),
    sp.staff_id is not null
  from public.restaurant_staff s
  left join public.restaurant_staff_permissions sp
    on sp.staff_id = s.id and sp.restaurant_id = s.restaurant_id
  where s.restaurant_id = p_restaurant_id
  order by s.created_at;
end;
$function$;

-- Central guard for owner/staff writes. RLS remains responsible for identity and
-- per-section permissions; this trigger adds the independent subscription gate.
create or replace function private.enforce_active_subscription_for_restaurant_write()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_old_restaurant_id uuid;
  v_new_restaurant_id uuid;
begin
  if public.is_super_admin() then
    if tg_op = 'DELETE' then return old; end if;
    return new;
  end if;

  if tg_table_name = 'restaurants' then
    if tg_op <> 'INSERT' then
      v_old_restaurant_id := (pg_catalog.to_jsonb(old)->>'id')::uuid;
    end if;
    if tg_op <> 'DELETE' then
      v_new_restaurant_id := (pg_catalog.to_jsonb(new)->>'id')::uuid;
    end if;
  else
    if tg_op <> 'INSERT' then
      v_old_restaurant_id := (pg_catalog.to_jsonb(old)->>'restaurant_id')::uuid;
    end if;
    if tg_op <> 'DELETE' then
      v_new_restaurant_id := (pg_catalog.to_jsonb(new)->>'restaurant_id')::uuid;
    end if;
  end if;

  if v_old_restaurant_id is not null
     and not private.restaurant_subscription_is_active(v_old_restaurant_id) then
    raise exception using
      errcode = '42501',
      message = 'انتهت التجربة أو الاشتراك. افتح صفحة الاشتراكات لتجديد الخدمة.';
  end if;

  if v_new_restaurant_id is not null
     and not private.restaurant_subscription_is_active(v_new_restaurant_id) then
    raise exception using
      errcode = '42501',
      message = 'انتهت التجربة أو الاشتراك. افتح صفحة الاشتراكات لتجديد الخدمة.';
  end if;

  if tg_op = 'DELETE' then return old; end if;
  return new;
end;
$function$;

revoke all on function private.enforce_active_subscription_for_restaurant_write() from public, anon, authenticated;

-- Root restaurant settings: owners cannot continue editing the workspace after expiry.
drop trigger if exists restaurants_active_subscription_write_guard on public.restaurants;
create trigger restaurants_active_subscription_write_guard
before update on public.restaurants
for each row execute function private.enforce_active_subscription_for_restaurant_write();

-- Orders and reviews contain operational/customer data and are writable only
-- while the restaurant subscription is active. Public inserts remain possible
-- only while the public restaurant status policy is also satisfied.
drop trigger if exists restaurant_orders_active_subscription_write_guard on public.restaurant_orders;
create trigger restaurant_orders_active_subscription_write_guard
before insert or update or delete on public.restaurant_orders
for each row execute function private.enforce_active_subscription_for_restaurant_write();

drop trigger if exists restaurant_reviews_active_subscription_write_guard on public.restaurant_reviews;
create trigger restaurant_reviews_active_subscription_write_guard
before insert or update or delete on public.restaurant_reviews
for each row execute function private.enforce_active_subscription_for_restaurant_write();

-- Existing insert/update plan guards already cover these resources. Add the
-- missing delete guards without changing their plan-limit logic.
drop trigger if exists restaurant_menus_active_subscription_delete_guard on public.restaurant_menus;
create trigger restaurant_menus_active_subscription_delete_guard
before delete on public.restaurant_menus
for each row execute function private.enforce_active_subscription_for_restaurant_write();

drop trigger if exists restaurant_branches_active_subscription_delete_guard on public.restaurant_branches;
create trigger restaurant_branches_active_subscription_delete_guard
before delete on public.restaurant_branches
for each row execute function private.enforce_active_subscription_for_restaurant_write();

drop trigger if exists restaurant_staff_active_subscription_delete_guard on public.restaurant_staff;
create trigger restaurant_staff_active_subscription_delete_guard
before delete on public.restaurant_staff
for each row execute function private.enforce_active_subscription_for_restaurant_write();

drop trigger if exists restaurant_offers_active_subscription_delete_guard on public.restaurant_offers;
create trigger restaurant_offers_active_subscription_delete_guard
before delete on public.restaurant_offers
for each row execute function private.enforce_active_subscription_for_restaurant_write();

-- These resource tables previously relied on owner/staff RLS without a complete
-- server-side subscription check for insert/update/delete.
drop trigger if exists restaurant_coupons_active_subscription_write_guard on public.restaurant_coupons;
create trigger restaurant_coupons_active_subscription_write_guard
before insert or update or delete on public.restaurant_coupons
for each row execute function private.enforce_active_subscription_for_restaurant_write();

drop trigger if exists restaurant_delivery_zones_active_subscription_write_guard on public.restaurant_delivery_zones;
create trigger restaurant_delivery_zones_active_subscription_write_guard
before insert or update or delete on public.restaurant_delivery_zones
for each row execute function private.enforce_active_subscription_for_restaurant_write();

drop trigger if exists restaurant_loyalty_settings_active_subscription_write_guard on public.restaurant_loyalty_settings;
create trigger restaurant_loyalty_settings_active_subscription_write_guard
before insert or update or delete on public.restaurant_loyalty_settings
for each row execute function private.enforce_active_subscription_for_restaurant_write();

drop trigger if exists restaurant_staff_invites_active_subscription_write_guard on public.restaurant_staff_invites;
create trigger restaurant_staff_invites_active_subscription_write_guard
before insert or update or delete on public.restaurant_staff_invites
for each row execute function private.enforce_active_subscription_for_restaurant_write();

drop trigger if exists restaurant_staff_permissions_active_subscription_write_guard on public.restaurant_staff_permissions;
create trigger restaurant_staff_permissions_active_subscription_write_guard
before insert or update or delete on public.restaurant_staff_permissions
for each row execute function private.enforce_active_subscription_for_restaurant_write();

-- Customer issue reports and the owner's issue-management actions are also
-- restaurant-scoped writes; preserve public reporting only while the restaurant
-- itself is publicly active.
drop trigger if exists site_issues_active_subscription_write_guard on public.site_issues;
create trigger site_issues_active_subscription_write_guard
before insert or update or delete on public.site_issues
for each row execute function private.enforce_active_subscription_for_restaurant_write();

-- Storage uploads and updates already have a plan/subscription trigger. Add the
-- missing delete-side check so an expired owner cannot mutate the media bucket
-- directly through the Storage API.
create or replace function private.enforce_active_subscription_for_menu_media_delete()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_slug text;
  v_restaurant_id uuid;
begin
  if public.is_super_admin() then return old; end if;
  if old.bucket_id <> 'menu-media' then return old; end if;

  if (storage.foldername(old.name))[1] is distinct from 'restaurants'
     or coalesce((storage.foldername(old.name))[2], '') = '' then
    raise exception using
      errcode = '42501',
      message = 'مسار ملف المطعم غير صالح';
  end if;

  v_slug := (storage.foldername(old.name))[2];
  select r.id into v_restaurant_id
  from public.restaurants r
  where r.slug = v_slug;

  if v_restaurant_id is null
     or not private.restaurant_subscription_is_active(v_restaurant_id) then
    raise exception using
      errcode = '42501',
      message = 'انتهت التجربة أو الاشتراك. لا يمكن حذف ملفات المطعم قبل التجديد.';
  end if;
  return old;
end;
$function$;

revoke all on function private.enforce_active_subscription_for_menu_media_delete() from public, anon, authenticated;

drop trigger if exists menu_media_active_subscription_delete_guard on storage.objects;
create trigger menu_media_active_subscription_delete_guard
before delete on storage.objects
for each row execute function private.enforce_active_subscription_for_menu_media_delete();

-- Public reviews are served through a deliberately narrow RPC. The base table
-- is no longer directly readable by anonymous clients, so customer_phone and
-- other private columns cannot be enumerated through PostgREST.
drop policy if exists restaurant_reviews_public_select on public.restaurant_reviews;
revoke select on table public.restaurant_reviews from anon, public;
grant select on table public.restaurant_reviews to authenticated;

create or replace function public.get_public_restaurant_reviews(p_restaurant_slug text)
returns table (
  rating smallint,
  customer_name text,
  comment text,
  created_at timestamptz
)
language sql
stable
security definer
set search_path = ''
as $function$
  select
    rr.rating,
    rr.customer_name,
    rr.comment,
    rr.created_at
  from public.restaurant_reviews rr
  join public.restaurants r on r.id = rr.restaurant_id
  where r.slug = p_restaurant_slug
    and rr.is_approved is true
    and public.get_public_restaurant_status(r.id) is true
  order by rr.created_at desc
  limit 100;
$function$;

revoke all on function public.get_public_restaurant_reviews(text) from public, anon, authenticated;
grant execute on function public.get_public_restaurant_reviews(text) to anon, authenticated;

create index if not exists restaurant_reviews_public_lookup_idx
  on public.restaurant_reviews (restaurant_id, created_at desc)
  where is_approved is true;

comment on function public.get_public_restaurant_reviews(text) is
  'Returns only approved public review fields for one published, active restaurant. Never returns customer phone numbers.';
