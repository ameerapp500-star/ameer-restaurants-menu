-- Reports-only staff must not gain direct access to full order rows.
-- Provide a limited projection through a permission-checked, branch-scoped RPC.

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
      and private.staff_has_section_permission(p_restaurant_id, 't-orders')
  );
$$;

create or replace function public.get_staff_restaurant_report_orders(
  p_restaurant_id uuid,
  p_from timestamptz,
  p_to timestamptz,
  p_limit integer default 2000
)
returns table(
  order_code text,
  total numeric,
  status text,
  items jsonb,
  created_at timestamptz,
  branch_id uuid,
  branch_name text
)
language plpgsql
stable
security definer
set search_path = pg_catalog, public, private
as $$
declare v_branch_id uuid;
begin
  if auth.uid() is null or not private.staff_has_section_permission(p_restaurant_id,'t-reports') then
    raise exception 'لا تملك صلاحية عرض تقارير المطعم';
  end if;

  select s.branch_id into v_branch_id
  from public.restaurant_staff s
  where s.restaurant_id=p_restaurant_id
    and s.user_id=(select auth.uid())
    and s.is_active
  limit 1;

  return query
  select o.order_code::text,o.total,o.status,o.items,o.created_at,o.branch_id,b.name::text
  from public.restaurant_orders o
  left join public.restaurant_branches b
    on b.id=o.branch_id and b.restaurant_id=o.restaurant_id
  where o.restaurant_id=p_restaurant_id
    and o.created_at>=p_from and o.created_at<=p_to
    and (v_branch_id is null or o.branch_id is not distinct from v_branch_id)
  order by o.created_at desc
  limit greatest(1,least(coalesce(p_limit,2000),2000));
end;
$$;

revoke all on function public.get_staff_restaurant_report_orders(uuid,timestamptz,timestamptz,integer) from public;
grant execute on function public.get_staff_restaurant_report_orders(uuid,timestamptz,timestamptz,integer) to authenticated;
