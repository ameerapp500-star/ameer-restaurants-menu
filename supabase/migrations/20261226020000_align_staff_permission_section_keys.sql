-- Align the live staff permission constraint and RPC allow-list with all
-- supported dashboard section keys. No staff rows or grants are modified.

alter table public.restaurant_staff_permissions
  drop constraint if exists restaurant_staff_permissions_allowed_sections_check;

alter table public.restaurant_staff_permissions
  add constraint restaurant_staff_permissions_allowed_sections_check
  check (allowed_sections <@ array[
    't-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches',
    't-delivery','t-coupons','t-loyalty','t-offers','t-panel-theme',
    't-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items',
    't-seasonal'
  ]::text[]);

create or replace function public.update_restaurant_staff_access(
  p_staff_id uuid,
  p_role text,
  p_branch_id uuid default null,
  p_permissions jsonb default null
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, private, auth
as $$
declare
  v_staff public.restaurant_staff%rowtype;
  v_owner uuid;
  v_allowed text[];
  v_valid constant text[] := array[
    't-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches',
    't-delivery','t-coupons','t-loyalty','t-offers','t-panel-theme',
    't-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items',
    't-seasonal'
  ]::text[];
begin
  select * into v_staff
  from public.restaurant_staff
  where id = p_staff_id
  for update;

  if not found then
    raise exception 'الموظف غير موجود';
  end if;

  select owner_id into v_owner
  from public.restaurants
  where id = v_staff.restaurant_id;

  if v_owner is distinct from (select auth.uid())
     and not public.is_super_admin() then
    raise exception 'غير مخول لتعديل صلاحيات الموظف';
  end if;

  if p_role is null or p_role not in ('manager','order_manager','menu_editor') then
    raise exception 'صلاحية الموظف غير صحيحة';
  end if;

  if p_branch_id is not null and not exists (
    select 1 from public.restaurant_branches
    where id = p_branch_id
      and restaurant_id = v_staff.restaurant_id
      and is_active
  ) then
    raise exception 'الفرع المحدد غير صالح';
  end if;

  if p_role = 'menu_editor' and p_branch_id is not null then
    raise exception 'إدارة المنيو مشتركة على مستوى المطعم؛ اختر كل الفروع لهذا الدور';
  end if;

  if p_role = 'manager' then
    if p_permissions is null
       or jsonb_typeof(p_permissions) <> 'array'
       or jsonb_array_length(p_permissions) = 0 then
      raise exception 'حدد قسماً واحداً على الأقل';
    end if;

    select coalesce(array_agg(distinct p.tab order by p.tab), array[]::text[])
      into v_allowed
    from jsonb_array_elements_text(p_permissions) as p(tab);

    if coalesce(cardinality(v_allowed), 0) = 0 then
      raise exception 'حدد قسماً صحيحاً واحداً على الأقل';
    end if;

    if exists (
      select 1 from unnest(v_allowed) as granted(tab)
      where not (granted.tab = any(v_valid))
    ) then
      raise exception 'توجد صلاحية قسم غير معتمدة';
    end if;

    if 't-kitchen' = any(v_allowed)
       and not ('t-orders' = any(v_allowed)) then
      raise exception 'صلاحية المطبخ تتطلب صلاحية الطلبات';
    end if;
  else
    select private.staff_default_sections(p_role) into v_allowed;
  end if;

  update public.restaurant_staff
  set role = p_role,
      branch_id = p_branch_id,
      updated_at = now()
  where id = p_staff_id
    and restaurant_id = v_staff.restaurant_id;

  insert into public.restaurant_staff_permissions(
    restaurant_id, staff_id, allowed_sections, updated_by, updated_at
  )
  values (
    v_staff.restaurant_id, p_staff_id, v_allowed, (select auth.uid()), now()
  )
  on conflict (staff_id) do update
  set restaurant_id = excluded.restaurant_id,
      allowed_sections = excluded.allowed_sections,
      updated_by = excluded.updated_by,
      updated_at = excluded.updated_at;
end;
$$;

revoke all on function public.update_restaurant_staff_access(uuid,text,uuid,jsonb)
  from public, anon;
grant execute on function public.update_restaurant_staff_access(uuid,text,uuid,jsonb)
  to authenticated;
