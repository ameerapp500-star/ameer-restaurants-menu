-- Premium-only storage and database enforcement for closed-screen promotional banners.
-- Banner configuration stays in restaurant_menus.data; no new table is required.

create or replace function private.enforce_closed_screen_banner_access()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_plan text;
  v_status text;
  v_payment_status text;
  v_expires timestamptz;
  v_banners jsonb;
begin
  if public.is_super_admin() then
    return new;
  end if;

  v_banners := coalesce(new.data #> '{restaurant,closedScreenBanners}', '[]'::jsonb);
  if jsonb_typeof(v_banners) <> 'array' then
    raise exception 'قائمة بنرات الإغلاق غير صالحة';
  end if;

  if jsonb_array_length(v_banners) = 0 then
    return new;
  end if;

  select s.plan_type, s.status, s.payment_status, coalesce(s.expires_at, s.trial_ends_at)
    into v_plan, v_status, v_payment_status, v_expires
  from public.subscriptions s
  where s.restaurant_id = new.restaurant_id;

  if (v_plan is distinct from 'premium' and v_plan is distinct from 'trial')
     or v_status is distinct from 'active'
     or (v_plan = 'premium' and v_payment_status is distinct from 'paid')
     or coalesce(v_expires, '-infinity'::timestamptz) <= now() then
    raise exception 'بنرات شاشة الإغلاق متاحة للتجربة الفعالة أو اشتراك Premium الفعال والمدفوع';
  end if;

  if jsonb_array_length(v_banners) > 50 then
    raise exception 'الحد الأقصى 50 بنراً لشاشة الإغلاق';
  end if;

  if exists (
    select 1
    from jsonb_array_elements(v_banners) as item(banner)
    where jsonb_typeof(item.banner) <> 'object'
       or coalesce(item.banner->>'type', '') not in ('image', 'video')
       or coalesce(item.banner->>'url', '') not like
          'https://ndthxabscezowspddxbn.supabase.co/storage/v1/object/public/menu-media/restaurants/%/closed-banner-%'
       or length(coalesce(item.banner->>'caption', '')) > 100
       or coalesce((item.banner->>'duration')::integer, 6) not between 3 and 30
       or coalesce(item.banner->>'active', 'true') not in ('true', 'false')
  ) then
    raise exception 'بيانات أحد بنرات الإغلاق غير صالحة';
  end if;

  return new;
end;
$$;

revoke all on function private.enforce_closed_screen_banner_access() from public, anon, authenticated;

drop trigger if exists enforce_closed_screen_banner_premium on public.restaurant_menus;
create trigger enforce_closed_screen_banner_premium
before insert or update of data on public.restaurant_menus
for each row execute function private.enforce_closed_screen_banner_access();


create or replace function private.enforce_closed_banner_storage_access()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, private, storage
as $$
declare
  v_slug text;
  v_owner uuid;
  v_plan text;
  v_status text;
  v_payment_status text;
  v_expires timestamptz;
begin
  if new.bucket_id <> 'menu-media'
     or new.name not like 'restaurants/%/closed-banner-%' then
    return new;
  end if;

  if public.is_super_admin() then
    return new;
  end if;

  v_slug := split_part(new.name, '/', 2);
  select r.owner_id, s.plan_type, s.status, s.payment_status, coalesce(s.expires_at, s.trial_ends_at)
    into v_owner, v_plan, v_status, v_payment_status, v_expires
  from public.restaurants r
  left join public.subscriptions s on s.restaurant_id = r.id
  where r.slug = v_slug;

  if v_owner is null or v_owner is distinct from auth.uid() then
    raise exception 'غير مخول لرفع بنرات هذا المطعم';
  end if;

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


create or replace function public.get_public_closed_screen_banners(p_restaurant_id uuid)
returns jsonb
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select coalesce(
    (
      select jsonb_agg(
        jsonb_build_object(
          'id', item.banner->>'id',
          'type', item.banner->>'type',
          'url', item.banner->>'url',
          'caption', coalesce(item.banner->>'caption', ''),
          'duration', coalesce((item.banner->>'duration')::integer, 6),
          'active', true
        )
        order by item.ordinality
      )
      from public.restaurants r
      join public.subscriptions s on s.restaurant_id = r.id
      join public.restaurant_menus m on m.restaurant_id = r.id
      cross join lateral jsonb_array_elements(
        case
          when jsonb_typeof(m.data #> '{restaurant,closedScreenBanners}') = 'array'
            then m.data #> '{restaurant,closedScreenBanners}'
          else '[]'::jsonb
        end
      ) with ordinality as item(banner, ordinality)
      where r.id = p_restaurant_id
        and r.is_published = true
        and r.maintenance_mode = false
        and s.plan_type in ('premium', 'trial')
        and s.status = 'active'
        and (s.plan_type = 'trial' or s.payment_status = 'paid')
        and coalesce(s.expires_at, s.trial_ends_at, '-infinity'::timestamptz) > now()
        and coalesce((item.banner->>'active')::boolean, true) = true
    ),
    '[]'::jsonb
  );
$$;

revoke all on function public.get_public_closed_screen_banners(uuid) from public, anon, authenticated;
grant execute on function public.get_public_closed_screen_banners(uuid) to anon, authenticated;
