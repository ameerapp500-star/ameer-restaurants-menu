-- Run after the hardening migration in a staging database.
-- Read-only verification: raises an exception if a dangerous public policy remains.

do $verify$
declare
  bad record;
  missing_rls text;
begin
  select string_agg(t.tablename, ', ')
    into missing_rls
  from (values
    ('restaurant_menus'),('restaurant_orders'),('restaurant_reviews'),
    ('restaurant_stats'),('restaurants'),('site_issues'),
    ('subscriptions'),('super_admins')
  ) as t(tablename)
  join pg_tables p on p.schemaname='public' and p.tablename=t.tablename
  where not p.rowsecurity;

  if missing_rls is not null then
    raise exception 'RLS is disabled on: %', missing_rls;
  end if;

  if not exists (
    select 1 from pg_proc p
    where p.oid = to_regprocedure('public.is_super_admin()')
      and p.prosecdef = true
      and coalesce(array_to_string(p.proconfig, ','), '') like '%search_path=public, pg_temp%'
  ) then
    raise exception 'is_super_admin() must be SECURITY DEFINER with search_path public, pg_temp.';
  end if;

  if has_function_privilege('anon', 'public.verify_restaurant_pin(text,text)', 'EXECUTE')
     or has_function_privilege('authenticated', 'public.verify_restaurant_pin(text,text)', 'EXECUTE') then
    raise exception 'verify_restaurant_pin must not be executable by client roles.';
  end if;
  if has_function_privilege('anon', 'public.is_super_admin()', 'EXECUTE')
     or not has_function_privilege('authenticated', 'public.is_super_admin()', 'EXECUTE') then
    raise exception 'is_super_admin must be executable only by authenticated client role.';
  end if;

  if not exists (
    select 1 from pg_proc p
    where p.oid = to_regprocedure('public.get_super_admin_kpis()')
      and p.prosecdef = true
      and coalesce(array_to_string(p.proconfig, ','), '') like '%search_path=public, pg_temp%'
  ) then
    raise exception 'get_super_admin_kpis must be SECURITY DEFINER with a locked search_path.';
  end if;
  if has_function_privilege('anon', 'public.get_super_admin_kpis()', 'EXECUTE')
     or not has_function_privilege('authenticated', 'public.get_super_admin_kpis()', 'EXECUTE') then
    raise exception 'get_super_admin_kpis must be executable only by authenticated client role.';
  end if;

  select p.tablename, p.policyname, p.cmd, p.roles
    into bad
  from pg_policies p
  where p.schemaname='public'
    and (
      (p.tablename='restaurant_orders' and p.cmd in ('SELECT','UPDATE','DELETE')
        and ( 'anon'=any(p.roles) or 'public'=any(p.roles)))
      or (p.tablename='restaurant_reviews' and p.cmd in ('UPDATE','DELETE')
        and ('anon'=any(p.roles) or 'public'=any(p.roles)))
      or (p.tablename='subscriptions' and p.cmd='SELECT'
        and ('anon'=any(p.roles) or 'public'=any(p.roles)))
      or (p.tablename='restaurant_stats' and p.cmd='SELECT'
        and ('anon'=any(p.roles) or 'public'=any(p.roles)))
      or (p.tablename='restaurants' and p.cmd='SELECT'
        and ('anon'=any(p.roles) or 'public'=any(p.roles)))
      or (p.tablename='restaurant_menus' and p.cmd in ('INSERT','UPDATE','DELETE')
        and ('anon'=any(p.roles) or 'public'=any(p.roles)))
      or (p.tablename='site_issues' and p.cmd in ('SELECT','UPDATE','DELETE')
        and ('anon'=any(p.roles) or 'public'=any(p.roles)))
    )
  limit 1;

  if found then
    raise exception 'Dangerous public policy remains: table %, policy %, command %, roles %',
      bad.tablename, bad.policyname, bad.cmd, bad.roles;
  end if;

  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='restaurant_menus'
      and policyname='restaurant_menus_public_select' and cmd='SELECT'
  ) then
    raise exception 'Public menu SELECT policy is missing.';
  end if;

  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='restaurant_orders'
      and policyname='restaurant_orders_customer_insert' and cmd='INSERT'
  ) then
    raise exception 'Customer order INSERT policy is missing.';
  end if;

  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='restaurant_orders'
      and policyname='restaurant_orders_customer_insert'
      and with_check like '%order_code%'
      and with_check like '%jsonb_array_length%'
      and with_check like '%get_public_restaurant_status%'
      and with_check like '%order_type%'
      and with_check like '%customer_name%'
      and with_check like '%customer_phone%'
      and with_check like '%customer_address%'
      and with_check like '%jsonb_array_elements%'
      and with_check like '%total%'
  ) then
    raise exception 'Customer order INSERT validation is incomplete.';
  end if;

  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='restaurant_reviews'
      and policyname='restaurant_reviews_public_select'
      and cmd='SELECT' and qual like '%is_approved = true%'
  ) then
    raise exception 'Approved-only public review SELECT policy is missing.';
  end if;

  if exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='subscriptions'
      and cmd='SELECT' and ('anon'=any(roles) or 'public'=any(roles))
  ) then
    raise exception 'Public subscription SELECT policy remains.';
  end if;

  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='restaurant_reviews'
      and policyname='restaurant_reviews_public_insert'
      and cmd='INSERT'
      and with_check like '%customer_name%'
      and with_check like '%customer_phone%'
      and with_check like '%comment%'
  ) then
    raise exception 'Public review INSERT limits are missing.';
  end if;

  if not exists (
    select 1 from pg_policies
    where schemaname='public' and tablename='site_issues'
      and policyname='site_issues_public_insert'
      and cmd='INSERT'
      and with_check like '%message%'
      and with_check like '%page_url%'
      and with_check like '%device_info%'
  ) then
    raise exception 'Public issue INSERT limits are missing.';
  end if;

  if not exists (
    select 1 from pg_proc p
    where p.oid = to_regprocedure('public.get_public_order_status(uuid,text)')
      and p.prosecdef = true
      and coalesce(array_to_string(p.proconfig, ','), '') like '%search_path=public, pg_temp%'
  ) then
    raise exception 'Public order status RPC must use SECURITY DEFINER with locked search_path.';
  end if;

  if exists (
    select 1
    from pg_policies p
    where p.schemaname='public'
      and p.tablename in (
        'restaurant_menus','restaurant_orders','restaurant_reviews',
        'restaurant_stats','restaurants','site_issues','subscriptions'
      )
      and ('anon'=any(p.roles) or 'public'=any(p.roles))
      and not (
        (p.tablename='restaurant_menus' and p.cmd='SELECT' and p.policyname='restaurant_menus_public_select')
        or (p.tablename='restaurant_orders' and p.cmd='INSERT' and p.policyname='restaurant_orders_customer_insert')
        or (p.tablename='restaurant_reviews' and p.cmd='INSERT' and p.policyname='restaurant_reviews_public_insert')
        or (p.tablename='restaurant_reviews' and p.cmd='SELECT' and p.policyname='restaurant_reviews_public_select')
        or (p.tablename='site_issues' and p.cmd='INSERT' and p.policyname='site_issues_public_insert')
      )
  ) then
    raise exception 'Unexpected public/anon policy remains on a protected table.';
  end if;
end;
$verify$;

-- Inspect the resulting policies without exposing any row data.
select tablename, policyname, cmd, roles, qual, with_check
from pg_policies
where schemaname='public'
  and tablename in (
    'restaurant_menus','restaurant_orders','restaurant_reviews',
    'restaurant_stats','restaurants','site_issues','subscriptions','super_admins'
  )
order by tablename, policyname;
