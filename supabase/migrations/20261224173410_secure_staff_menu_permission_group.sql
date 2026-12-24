-- The menu is stored as one JSON document. Require the complete menu group
-- before allowing staff to update it, preventing a single-tab grant from
-- changing unrelated menu fields through the REST API.

alter table public.restaurant_staff_permissions
  drop constraint if exists restaurant_staff_permissions_allowed_sections_check;

alter table public.restaurant_staff_permissions
  add constraint restaurant_staff_permissions_allowed_sections_check check (
    allowed_sections <@ array[
      't-orders','t-kitchen','t-issues','t-reviews','t-reports',
      't-media','t-colors','t-cats','t-items',
      't-delivery','t-offers','t-coupons','t-loyalty','t-panel-theme','t-seasonal'
    ]::text[]
  );

create or replace function private.staff_has_menu_permission(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select
    private.staff_has_section_permission(p_restaurant_id, 't-items')
    and private.staff_has_section_permission(p_restaurant_id, 't-cats')
    and private.staff_has_section_permission(p_restaurant_id, 't-media')
    and private.staff_has_section_permission(p_restaurant_id, 't-colors');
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
    't-media','t-colors','t-cats','t-items',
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
  if (
    ('t-items'=any(v_allowed)) or ('t-cats'=any(v_allowed))
    or ('t-media'=any(v_allowed)) or ('t-colors'=any(v_allowed))
  ) and not (
    't-items'=any(v_allowed) and 't-cats'=any(v_allowed)
    and 't-media'=any(v_allowed) and 't-colors'=any(v_allowed)
  ) then
    raise exception 'أقسام المنيو مترابطة؛ حدد الأصناف والأقسام والصور والألوان معاً';
  end if;
  insert into public.restaurant_staff_permissions(
    restaurant_id,staff_id,allowed_sections,updated_by,updated_at
  ) values (
    v_restaurant_id,p_staff_id,
    coalesce((select array_agg(distinct x order by x) from unnest(v_allowed) x), array[]::text[]),
    (select auth.uid()),now()
  )
  on conflict(staff_id) do update
    set allowed_sections=excluded.allowed_sections,
        updated_by=excluded.updated_by,
        updated_at=now();
end;
$$;
