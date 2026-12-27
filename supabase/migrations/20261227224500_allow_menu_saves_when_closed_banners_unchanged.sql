-- Allow Basic/Pro restaurants to save unrelated menu and customer-theme edits
-- while preserving the Premium/trial-only guard for closed-screen banner changes.
-- The banner array is compared with OLD before applying entitlement checks.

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

  -- A menu/theme save rewrites the complete JSON document. If the banner
  -- configuration itself is unchanged, do not treat that write as a banner edit.
  if tg_op = 'UPDATE' then
    if (new.data #> '{restaurant,closedScreenBanners}')
       is not distinct from
       (old.data #> '{restaurant,closedScreenBanners}') then
      return new;
    end if;
  end if;

  v_banners := coalesce(new.data #> '{restaurant,closedScreenBanners}', '[]'::jsonb);
  if jsonb_typeof(v_banners) <> 'array' then
    raise exception 'قائمة بنرات الإغلاق غير صالحة';
  end if;

  -- Removing existing banners is allowed; adding or changing them remains gated.
  if jsonb_array_length(v_banners) = 0 then
    return new;
  end if;

  select s.plan_type, s.status, s.payment_status, coalesce(s.expires_at, s.trial_ends_at)
    into v_plan, v_status, v_payment_status, v_expires
  from public.subscriptions s
  where s.restaurant_id = new.restaurant_id;

  if (v_plan not in ('premium', 'trial'))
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
