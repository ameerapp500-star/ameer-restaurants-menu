-- Enforce the approved Basic / Pro / Premium quotas on the server.
-- Trial accounts receive Basic limits for their 7-day trial.
create schema if not exists private;
revoke all on schema private from public, anon, authenticated;

create or replace function private.plan_limits_for_restaurant(p_restaurant_id uuid)
returns table(plan_type text, max_items integer, max_images integer)
language sql stable security definer set search_path = pg_catalog, public
as $$
  select coalesce(s.plan_type, 'trial'),
    case coalesce(s.plan_type, 'trial') when 'premium' then null when 'pro' then 300 else 150 end,
    case coalesce(s.plan_type, 'trial') when 'premium' then 1500 when 'pro' then 500 else 250 end
  from public.restaurants r left join public.subscriptions s on s.restaurant_id = r.id
  where r.id = p_restaurant_id;
$$;

create or replace function public.get_restaurant_plan_usage(p_restaurant_id uuid)
returns jsonb language plpgsql security definer
set search_path = pg_catalog, public, storage, private
as $$
declare
  v_slug text; v_owner uuid; v_plan text; v_max_items integer; v_max_images integer;
  v_items integer := 0; v_images integer := 0;
begin
  select r.slug, r.owner_id into v_slug, v_owner from public.restaurants r where r.id = p_restaurant_id;
  if not found then raise exception 'المطعم غير موجود'; end if;
  if v_owner is distinct from auth.uid() and not public.is_super_admin() then
    raise exception 'غير مخول لعرض استخدام هذا المطعم';
  end if;
  select l.plan_type, l.max_items, l.max_images into v_plan, v_max_items, v_max_images
  from private.plan_limits_for_restaurant(p_restaurant_id) l;
  select coalesce(jsonb_array_length(m.data->'items'), 0) into v_items
  from public.restaurant_menus m where m.restaurant_id = p_restaurant_id;
  v_items := coalesce(v_items, 0);
  select count(*)::integer into v_images from storage.objects o
  where o.bucket_id = 'menu-media'
    and (storage.foldername(o.name))[1] = 'restaurants'
    and (storage.foldername(o.name))[2] = v_slug
    and o.archived_at is null and not o.is_delete_marker;
  return jsonb_build_object('plan_type',v_plan,'items_used',v_items,'item_limit',v_max_items,'images_used',v_images,'image_limit',v_max_images);
end;
$$;
revoke all on function public.get_restaurant_plan_usage(uuid) from public, anon;
grant execute on function public.get_restaurant_plan_usage(uuid) to authenticated;

create or replace function private.enforce_restaurant_menu_plan_limits()
returns trigger language plpgsql security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_owner uuid; v_plan text; v_max_items integer; v_max_images integer; v_count integer;
  v_sub_status text; v_payment_status text; v_expires timestamptz; v_trial_ends timestamptz;
begin
  if public.is_super_admin() then return new; end if;
  select r.owner_id, s.plan_type, s.status, s.payment_status, s.expires_at, s.trial_ends_at
    into v_owner, v_plan, v_sub_status, v_payment_status, v_expires, v_trial_ends
  from public.restaurants r left join public.subscriptions s on s.restaurant_id = r.id
  where r.id = new.restaurant_id;
  if v_owner is null or v_owner is distinct from auth.uid() then raise exception 'غير مخول لتعديل منيو هذا المطعم'; end if;
  if v_sub_status is distinct from 'active'
     or (coalesce(v_plan, 'trial') = 'trial' and coalesce(v_trial_ends, v_expires, '-infinity'::timestamptz) <= now())
     or (coalesce(v_plan, 'trial') <> 'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires, '-infinity'::timestamptz) <= now())) then
    raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';
  end if;
  select l.plan_type, l.max_items, l.max_images into v_plan, v_max_items, v_max_images
  from private.plan_limits_for_restaurant(new.restaurant_id) l;
  v_count := coalesce(jsonb_array_length(new.data->'items'), 0);
  if position('data:image/' in lower(new.data::text)) > 0 then
    raise exception 'ارفع الصور من معرض المنصة إلى التخزين، ولا تستخدم صوراً مضمنة داخل المنيو';
  end if;
  if v_max_items is not null and v_count > v_max_items then
    raise exception 'تجاوزت حد الأصناف في باقتك: الحد % صنفاً، الموجود %', v_max_items, v_count;
  end if;
  return new;
end;
$$;
drop trigger if exists enforce_restaurant_menu_plan_limits on public.restaurant_menus;
create trigger enforce_restaurant_menu_plan_limits before insert or update of data on public.restaurant_menus
for each row execute function private.enforce_restaurant_menu_plan_limits();

create or replace function private.enforce_menu_media_plan_limits()
returns trigger language plpgsql security definer
set search_path = pg_catalog, public, storage, private
as $$
declare
  v_slug text; v_owner uuid; v_plan text; v_max_items integer; v_max_images integer; v_count integer;
  v_sub_status text; v_payment_status text; v_expires timestamptz; v_trial_ends timestamptz; v_restaurant_id uuid;
begin
  if new.bucket_id <> 'menu-media' then return new; end if;
  if (storage.foldername(new.name))[1] <> 'restaurants' or coalesce((storage.foldername(new.name))[2], '') = '' then
    raise exception 'مسار الصورة غير صالح';
  end if;
  v_slug := (storage.foldername(new.name))[2];
  if public.is_super_admin() then return new; end if;
  select r.id, r.owner_id, s.plan_type, s.status, s.payment_status, s.expires_at, s.trial_ends_at
    into v_restaurant_id, v_owner, v_plan, v_sub_status, v_payment_status, v_expires, v_trial_ends
  from public.restaurants r left join public.subscriptions s on s.restaurant_id = r.id where r.slug = v_slug;
  if v_owner is null or v_owner is distinct from auth.uid() then raise exception 'غير مخول لرفع الصور لهذا المطعم'; end if;
  if v_sub_status is distinct from 'active'
     or (coalesce(v_plan, 'trial') = 'trial' and coalesce(v_trial_ends, v_expires, '-infinity'::timestamptz) <= now())
     or (coalesce(v_plan, 'trial') <> 'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires, '-infinity'::timestamptz) <= now())) then
    raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';
  end if;
  select l.plan_type, l.max_items, l.max_images into v_plan, v_max_items, v_max_images
  from private.plan_limits_for_restaurant(v_restaurant_id) l;
  if tg_op = 'UPDATE' then
    select count(*)::integer into v_count from storage.objects o
    where o.bucket_id = 'menu-media' and (storage.foldername(o.name))[1] = 'restaurants'
      and (storage.foldername(o.name))[2] = v_slug and o.id <> old.id
      and o.archived_at is null and not o.is_delete_marker;
  else
    select count(*)::integer into v_count from storage.objects o
    where o.bucket_id = 'menu-media' and (storage.foldername(o.name))[1] = 'restaurants'
      and (storage.foldername(o.name))[2] = v_slug
    and o.archived_at is null and not o.is_delete_marker;
  end if;
  if v_count >= v_max_images then raise exception 'وصلت حد الصور في باقتك: الحد % صورة', v_max_images; end if;
  return new;
end;
$$;
drop trigger if exists enforce_menu_media_plan_limits on storage.objects;
create trigger enforce_menu_media_plan_limits before insert or update on storage.objects
for each row execute function private.enforce_menu_media_plan_limits();

revoke all on function private.plan_limits_for_restaurant(uuid) from public, anon, authenticated;
revoke all on function private.enforce_restaurant_menu_plan_limits() from public, anon, authenticated;
revoke all on function private.enforce_menu_media_plan_limits() from public, anon, authenticated;

-- Keep quotas active even when the platform administrator edits a restaurant.
create or replace function private.enforce_restaurant_menu_plan_limits()
returns trigger language plpgsql security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_owner uuid; v_plan text; v_max_items integer; v_max_images integer; v_count integer;
  v_sub_status text; v_payment_status text; v_expires timestamptz; v_trial_ends timestamptz;
begin
  select r.owner_id, s.plan_type, s.status, s.payment_status, s.expires_at, s.trial_ends_at
    into v_owner, v_plan, v_sub_status, v_payment_status, v_expires, v_trial_ends
  from public.restaurants r left join public.subscriptions s on s.restaurant_id = r.id where r.id = new.restaurant_id;
  if v_owner is null or (v_owner is distinct from auth.uid() and not public.is_super_admin()) then raise exception 'غير مخول لتعديل منيو هذا المطعم'; end if;
  if v_sub_status is distinct from 'active'
     or (coalesce(v_plan, 'trial') = 'trial' and coalesce(v_trial_ends, v_expires, '-infinity'::timestamptz) <= now())
     or (coalesce(v_plan, 'trial') <> 'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires, '-infinity'::timestamptz) <= now())) then
    raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';
  end if;
  if position('data:image/' in lower(new.data::text)) > 0 then raise exception 'ارفع الصور من معرض المنصة إلى التخزين، ولا تستخدم صوراً مضمنة داخل المنيو'; end if;
  select l.plan_type, l.max_items, l.max_images into v_plan, v_max_items, v_max_images from private.plan_limits_for_restaurant(new.restaurant_id) l;
  v_count := coalesce(jsonb_array_length(new.data->'items'), 0);
  if v_max_items is not null and v_count > v_max_items then raise exception 'تجاوزت حد الأصناف في باقتك: الحد % صنفاً، الموجود %', v_max_items, v_count; end if;
  return new;
end;
$$;

create or replace function private.enforce_menu_media_plan_limits()
returns trigger language plpgsql security definer
set search_path = pg_catalog, public, storage, private
as $$
declare
  v_slug text; v_owner uuid; v_plan text; v_max_items integer; v_max_images integer; v_count integer;
  v_sub_status text; v_payment_status text; v_expires timestamptz; v_trial_ends timestamptz; v_restaurant_id uuid;
begin
  if new.bucket_id <> 'menu-media' then return new; end if;
  if (storage.foldername(new.name))[1] <> 'restaurants' or coalesce((storage.foldername(new.name))[2], '') = '' then raise exception 'مسار الصورة غير صالح'; end if;
  v_slug := (storage.foldername(new.name))[2];
  select r.id, r.owner_id, s.plan_type, s.status, s.payment_status, s.expires_at, s.trial_ends_at
    into v_restaurant_id, v_owner, v_plan, v_sub_status, v_payment_status, v_expires, v_trial_ends
  from public.restaurants r left join public.subscriptions s on s.restaurant_id = r.id where r.slug = v_slug;
  if v_owner is null or (v_owner is distinct from auth.uid() and not public.is_super_admin()) then raise exception 'غير مخول لرفع الصور لهذا المطعم'; end if;
  if v_sub_status is distinct from 'active'
     or (coalesce(v_plan, 'trial') = 'trial' and coalesce(v_trial_ends, v_expires, '-infinity'::timestamptz) <= now())
     or (coalesce(v_plan, 'trial') <> 'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires, '-infinity'::timestamptz) <= now())) then
    raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';
  end if;
  select l.plan_type, l.max_items, l.max_images into v_plan, v_max_items, v_max_images from private.plan_limits_for_restaurant(v_restaurant_id) l;
  if tg_op = 'UPDATE' then
    select count(*)::integer into v_count from storage.objects o where o.bucket_id = 'menu-media'
      and (storage.foldername(o.name))[1] = 'restaurants' and (storage.foldername(o.name))[2] = v_slug and o.id <> old.id
      and o.archived_at is null and not o.is_delete_marker;
  else
    select count(*)::integer into v_count from storage.objects o where o.bucket_id = 'menu-media'
      and (storage.foldername(o.name))[1] = 'restaurants' and (storage.foldername(o.name))[2] = v_slug
      and o.archived_at is null and not o.is_delete_marker;
  end if;
  if v_count >= v_max_images then raise exception 'وصلت حد الصور في باقتك: الحد % صورة', v_max_images; end if;
  return new;
end;
$$;
