-- Resolve the actor from the Storage row itself. Storage API authenticates the
-- request and writes the authenticated user into storage.objects.owner; relying
-- only on auth.uid() inside this trigger can fail in the Storage DB session.
create or replace function private.enforce_closed_banner_storage_access()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, private, storage
as $$
declare
  v_slug text;
  v_actor_id uuid;
  v_plan text;
  v_status text;
  v_payment_status text;
  v_expires timestamptz;
begin
  if new.bucket_id <> 'menu-media'
     or new.name not like '%restaurants/%/closed-banner-%' then
    return new;
  end if;

  v_actor_id := coalesce(new.owner, auth.uid());

  if public.is_super_admin() then
    return new;
  end if;

  v_slug := substring(new.name from 'restaurants/([^/]+)/closed-banner-[^/]+$');

  if v_slug is null or not exists (
    select 1
    from public.restaurants r
    where r.slug = v_slug
      and (
        r.owner_id = v_actor_id
        or exists (
          select 1
          from public.restaurant_staff s
          left join public.restaurant_staff_permissions sp
            on sp.staff_id = s.id
           and sp.restaurant_id = s.restaurant_id
          where s.restaurant_id = r.id
            and s.user_id = v_actor_id
            and s.is_active
            and 't-media' = any(
              coalesce(sp.allowed_sections, private.staff_default_sections(s.role))
            )
        )
      )
  ) then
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
