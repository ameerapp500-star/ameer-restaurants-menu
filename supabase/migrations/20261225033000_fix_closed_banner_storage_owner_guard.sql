-- Align closed-screen banner storage authorization with the restaurant media RLS helper.
-- Accept only the active free trial or a paid, active Premium subscription.
-- Resolve the restaurant slug from the object key even if a storage adapter prefixes it.

create or replace function private.can_manage_menu_media_object(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select
    case
      when substring(p_object_name from 'restaurants/([^/]+)/') is null then false
      else exists (
        select 1
        from public.restaurants r
        where r.slug = substring(p_object_name from 'restaurants/([^/]+)/')
          and (
            private.is_restaurant_owner_or_admin(r.id)
            or private.staff_has_section_permission(r.id, 't-media')
          )
      )
    end;
$$;

revoke all on function private.can_manage_menu_media_object(text) from public, anon;
grant execute on function private.can_manage_menu_media_object(text) to authenticated;

create or replace function private.enforce_closed_banner_storage_access()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, private, storage
as $$
declare
  v_slug text;
  v_plan text;
  v_status text;
  v_payment_status text;
  v_expires timestamptz;
begin
  if new.bucket_id <> 'menu-media'
     or new.name not like '%restaurants/%/closed-banner-%' then
    return new;
  end if;

  if public.is_super_admin() then
    return new;
  end if;

  v_slug := substring(new.name from 'restaurants/([^/]+)/closed-banner-[^/]+$');
  if v_slug is null or not private.can_manage_menu_media_object(new.name) then
    raise exception 'غير مخول لرفع بنرات هذا المطعم';
  end if;

  select s.plan_type, s.status, s.payment_status,
         coalesce(s.expires_at, s.trial_ends_at)
    into v_plan, v_status, v_payment_status, v_expires
  from public.restaurants r
  join public.subscriptions s on s.restaurant_id = r.id
  where r.slug = v_slug;

  if (v_plan is distinct from 'premium' and v_plan is distinct from 'trial')
     or v_status is distinct from 'active'
     or (v_plan = 'premium' and v_payment_status is distinct from 'paid')
     or coalesce(v_expires, '-infinity'::timestamptz) <= now() then
    raise exception 'رفع بنرات شاشة الإغلاق متاح للتجربة الفعالة أو اشتراك Premium الفعال والمدفوع';
  end if;

  return new;
end;
$$;

revoke all on function private.enforce_closed_banner_storage_access() from public, anon, authenticated;

drop trigger if exists enforce_closed_banner_storage_premium on storage.objects;
create trigger enforce_closed_banner_storage_premium
before insert or update of bucket_id, name on storage.objects
for each row execute function private.enforce_closed_banner_storage_access();
