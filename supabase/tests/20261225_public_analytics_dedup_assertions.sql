-- Runtime and privilege assertions for public analytics deduplication.
-- Run only on a local/disposable Supabase database with at least one published,
-- active restaurant fixture. All counter and dedup writes are rolled back.
begin;

do $test$
declare
  v_restaurant_id uuid;
  v_visitor_id uuid := pg_catalog.gen_random_uuid();
  v_session_id uuid := pg_catalog.gen_random_uuid();
  v_second_session_id uuid := pg_catalog.gen_random_uuid();
  v_second_visitor_id uuid := pg_catalog.gen_random_uuid();
  v_visits_before bigint := 0;
  v_visits_after bigint := 0;
  v_monthly_visits_before bigint := 0;
  v_monthly_visits_after bigint := 0;
  v_menu_views_before bigint := 0;
  v_menu_views_after bigint := 0;
  v_month date := pg_catalog.date_trunc('month', pg_catalog.now())::date;
  v_function_config text[];
begin
  if has_table_privilege('anon', 'private.public_analytics_dedup', 'SELECT')
     or has_table_privilege('authenticated', 'private.public_analytics_dedup', 'SELECT') then
    raise exception 'FAIL: analytics deduplication table is directly readable';
  end if;

  if not exists (
    select 1
    from pg_catalog.pg_class c
    join pg_catalog.pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'private'
      and c.relname = 'public_analytics_dedup'
      and c.relrowsecurity is true
  ) then
    raise exception 'FAIL: analytics deduplication table does not have RLS enabled';
  end if;

  if not exists (
    select 1
    from pg_catalog.pg_index i
    join pg_catalog.pg_class x on x.oid = i.indexrelid
    where x.relname = 'public_analytics_dedup_daily_visit_uidx'
      and i.indisunique
  ) or not exists (
    select 1
    from pg_catalog.pg_index i
    join pg_catalog.pg_class x on x.oid = i.indexrelid
    where x.relname = 'public_analytics_dedup_daily_menu_view_uidx'
      and i.indisunique
  ) then
    raise exception 'FAIL: unique deduplication indexes are missing';
  end if;

  select p.proconfig into v_function_config
  from pg_catalog.pg_proc p
  where p.oid = 'public.record_public_visit(uuid,uuid)'::regprocedure;
  if array_position(coalesce(v_function_config, array[]::text[]), 'search_path=""') is null then
    raise exception 'FAIL: visit RPC does not pin an empty search_path';
  end if;

  select p.proconfig into v_function_config
  from pg_catalog.pg_proc p
  where p.oid = 'public.record_public_menu_view(uuid,uuid,uuid)'::regprocedure;
  if array_position(coalesce(v_function_config, array[]::text[]), 'search_path=""') is null then
    raise exception 'FAIL: menu-view RPC does not pin an empty search_path';
  end if;

  if not has_function_privilege('anon', 'public.record_public_visit(uuid,uuid)', 'EXECUTE')
     or not has_function_privilege('authenticated', 'public.record_public_visit(uuid,uuid)', 'EXECUTE')
     or not has_function_privilege('anon', 'public.record_public_menu_view(uuid,uuid,uuid)', 'EXECUTE')
     or not has_function_privilege('authenticated', 'public.record_public_menu_view(uuid,uuid,uuid)', 'EXECUTE') then
    raise exception 'FAIL: intended analytics RPC grants are missing';
  end if;

  if has_function_privilege('anon', 'public.record_public_visit(uuid)', 'EXECUTE')
     or has_function_privilege('authenticated', 'public.record_public_visit(uuid)', 'EXECUTE')
     or has_function_privilege('anon', 'public.record_public_menu_view(uuid)', 'EXECUTE')
     or has_function_privilege('authenticated', 'public.record_public_menu_view(uuid)', 'EXECUTE') then
    raise exception 'FAIL: legacy analytics RPC overloads remain executable';
  end if;

  select r.id into v_restaurant_id
  from public.restaurants r
  where public.get_public_restaurant_status(r.id) is true
  limit 1;

  if v_restaurant_id is null then
    raise exception 'FAIL: test requires a published active restaurant fixture';
  end if;

  select coalesce(s.visits_count, 0) into v_visits_before
  from public.restaurant_stats s
  where s.restaurant_id = v_restaurant_id;
  v_visits_before := coalesce(v_visits_before, 0);

  select coalesce(a.visits_count, 0), coalesce(a.menu_views_count, 0)
    into v_monthly_visits_before, v_menu_views_before
  from public.restaurant_monthly_analytics a
  where a.restaurant_id = v_restaurant_id and a.month_start = v_month;
  v_monthly_visits_before := coalesce(v_monthly_visits_before, 0);
  v_menu_views_before := coalesce(v_menu_views_before, 0);

  if public.record_public_visit(v_restaurant_id, v_visitor_id) is distinct from true then
    raise exception 'FAIL: first daily visit was not counted';
  end if;
  if public.record_public_visit(v_restaurant_id, v_visitor_id) is distinct from false then
    raise exception 'FAIL: repeated daily visit was counted';
  end if;

  select coalesce(s.visits_count, 0) into v_visits_after
  from public.restaurant_stats s
  where s.restaurant_id = v_restaurant_id;
  if v_visits_after <> v_visits_before + 1 then
    raise exception 'FAIL: daily visit counter did not increase exactly once';
  end if;

  if public.record_public_menu_view(v_restaurant_id, v_visitor_id, v_session_id) is distinct from true then
    raise exception 'FAIL: first menu view in session was not counted';
  end if;
  if public.record_public_menu_view(v_restaurant_id, v_visitor_id, v_session_id) is distinct from false then
    raise exception 'FAIL: repeated menu view in same session was counted';
  end if;
  if public.record_public_menu_view(v_restaurant_id, v_visitor_id, v_second_session_id) is distinct from false then
    raise exception 'FAIL: same visitor was counted again in a different session on the same day';
  end if;
  if public.record_public_menu_view(v_restaurant_id, v_second_visitor_id, v_second_session_id) is distinct from true then
    raise exception 'FAIL: a different visitor was not counted';
  end if;

  select coalesce(a.visits_count, 0), coalesce(a.menu_views_count, 0)
    into v_monthly_visits_after, v_menu_views_after
  from public.restaurant_monthly_analytics a
  where a.restaurant_id = v_restaurant_id and a.month_start = v_month;

  if v_monthly_visits_after <> v_monthly_visits_before + 1 then
    raise exception 'FAIL: monthly visits counter did not increase exactly once';
  end if;
  if v_menu_views_after <> v_menu_views_before + 2 then
    raise exception 'FAIL: menu views counter did not count once per distinct visitor per day';
  end if;

  raise notice 'PASS: daily visit idempotency, per-visitor daily menu-view idempotency, counter deltas, and private table grants.';
end;
$test$;

rollback;
