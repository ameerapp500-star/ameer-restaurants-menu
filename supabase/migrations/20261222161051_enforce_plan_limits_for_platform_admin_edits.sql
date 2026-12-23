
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
  from public.restaurants r left join public.subscriptions s on s.restaurant_id = r.id
  where r.id = new.restaurant_id;
  if v_owner is null or (v_owner is distinct from auth.uid() and not public.is_super_admin()) then
    raise exception 'غير مخول لتعديل منيو هذا المطعم';
  end if;
  if v_sub_status is distinct from 'active'
     or (coalesce(v_plan, 'trial') = 'trial' and coalesce(v_trial_ends, v_expires, '-infinity'::timestamptz) <= now())
     or (coalesce(v_plan, 'trial') <> 'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires, '-infinity'::timestamptz) <= now())) then
    raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';
  end if;
  if position('data:image/' in lower(new.data::text)) > 0 then
    raise exception 'ارفع الصور من معرض المنصة إلى التخزين، ولا تستخدم صوراً مضمنة داخل المنيو';
  end if;
  select l.plan_type, l.max_items, l.max_images into v_plan, v_max_items, v_max_images
  from private.plan_limits_for_restaurant(new.restaurant_id) l;
  v_count := coalesce(jsonb_array_length(new.data->'items'), 0);
  if v_max_items is not null and v_count > v_max_items then
    raise exception 'تجاوزت حد الأصناف في باقتك: الحد % صنفاً، الموجود %', v_max_items, v_count;
  end if;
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
  if (storage.foldername(new.name))[1] <> 'restaurants' or coalesce((storage.foldername(new.name))[2], '') = '' then
    raise exception 'مسار الصورة غير صالح';
  end if;
  v_slug := (storage.foldername(new.name))[2];
  select r.id, r.owner_id, s.plan_type, s.status, s.payment_status, s.expires_at, s.trial_ends_at
    into v_restaurant_id, v_owner, v_plan, v_sub_status, v_payment_status, v_expires, v_trial_ends
  from public.restaurants r left join public.subscriptions s on s.restaurant_id = r.id where r.slug = v_slug;
  if v_owner is null or (v_owner is distinct from auth.uid() and not public.is_super_admin()) then
    raise exception 'غير مخول لرفع الصور لهذا المطعم';
  end if;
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

