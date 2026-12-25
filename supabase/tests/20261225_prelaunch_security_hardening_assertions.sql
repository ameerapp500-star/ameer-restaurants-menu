-- Read-only assertions for the pre-launch hardening migration.
-- Run only against a local/disposable Supabase database after applying the migration.
-- This script does not create, update, or delete application rows.

do $$
declare
  v_result text;
  v_definition text;
  v_expected_triggers text[] := array[
    'restaurants_active_subscription_write_guard',
    'restaurant_orders_active_subscription_write_guard',
    'restaurant_reviews_active_subscription_write_guard',
    'restaurant_menus_active_subscription_delete_guard',
    'restaurant_branches_active_subscription_delete_guard',
    'restaurant_staff_active_subscription_delete_guard',
    'restaurant_offers_active_subscription_delete_guard',
    'restaurant_coupons_active_subscription_write_guard',
    'restaurant_delivery_zones_active_subscription_write_guard',
    'restaurant_loyalty_settings_active_subscription_write_guard',
    'restaurant_staff_invites_active_subscription_write_guard',
    'restaurant_staff_permissions_active_subscription_write_guard',
    'site_issues_active_subscription_write_guard',
    'menu_media_active_subscription_delete_guard'
  ];
  v_missing text[];
begin
  if has_table_privilege('anon', 'public.restaurant_reviews', 'SELECT') then
    raise exception 'FAIL: anon can still SELECT restaurant_reviews directly';
  end if;

  if not has_table_privilege('anon', 'public.restaurant_reviews', 'INSERT') then
    raise exception 'FAIL: anonymous review submission privilege was unintentionally removed';
  end if;

  if not has_table_privilege('authenticated', 'public.restaurant_reviews', 'SELECT') then
    raise exception 'FAIL: authenticated owner review access privilege was unintentionally removed';
  end if;

  if not has_function_privilege('anon', 'public.get_public_restaurant_reviews(text)', 'EXECUTE') then
    raise exception 'FAIL: anon cannot execute the safe public reviews RPC';
  end if;

  v_result := pg_get_function_result('public.get_public_restaurant_reviews(text)'::regprocedure);
  if position('customer_phone' in lower(v_result)) > 0 then
    raise exception 'FAIL: public reviews RPC result contains customer_phone';
  end if;
  if position('customer_name' in lower(v_result)) = 0
     or position('rating' in lower(v_result)) = 0
     or position('comment' in lower(v_result)) = 0 then
    raise exception 'FAIL: public reviews RPC is missing expected public fields';
  end if;

  if has_function_privilege('anon', 'private.restaurant_subscription_is_active(uuid)', 'EXECUTE') then
    raise exception 'FAIL: internal subscription helper is executable by anon';
  end if;

  v_definition := pg_get_functiondef('private.staff_has_section_permission(uuid,text)'::regprocedure);
  if position('restaurant_subscription_is_active' in v_definition) = 0 then
    raise exception 'FAIL: staff section permissions do not check subscription state';
  end if;

  select array_agg(x.name order by x.name)
    into v_missing
  from unnest(v_expected_triggers) as x(name)
  where not exists (
    select 1 from pg_trigger t
    where t.tgname = x.name and not t.tgisinternal
  );
  if coalesce(cardinality(v_missing), 0) > 0 then
    raise exception 'FAIL: missing subscription guard triggers: %', array_to_string(v_missing, ', ');
  end if;

  v_definition := pg_get_functiondef('private.enforce_active_subscription_for_menu_media_delete()'::regprocedure);
  if position('restaurant_subscription_is_active' in v_definition) = 0 then
    raise exception 'FAIL: Storage delete guard does not check subscription state';
  end if;

  v_definition := pg_get_functiondef('public.get_restaurant_access(uuid)'::regprocedure);
  if position('restaurant_subscription_is_active' in v_definition) = 0 then
    raise exception 'FAIL: staff access discovery does not check subscription state';
  end if;

  v_definition := pg_get_functiondef('public.get_my_restaurant_staff_permissions(uuid)'::regprocedure);
  if position('restaurant_subscription_is_active' in v_definition) = 0 then
    raise exception 'FAIL: staff permission RPC does not check subscription state';
  end if;

  v_definition := pg_get_functiondef('public.get_restaurant_staff_permission_matrix(uuid)'::regprocedure);
  if position('restaurant_subscription_is_active' in v_definition) = 0 then
    raise exception 'FAIL: staff permission matrix does not check subscription state';
  end if;

  raise notice 'PASS: review privacy grants, safe RPC shape, internal helper grants, staff subscription gate, and write guard triggers.';
end;
$$;
