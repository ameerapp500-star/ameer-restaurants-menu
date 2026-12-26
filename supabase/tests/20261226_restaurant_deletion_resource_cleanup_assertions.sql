-- Static regression assertions for tenant-owned usage after permanent restaurant deletion.
-- Run against a disposable QA database; this file performs no writes.
do $test$
declare
  v_table regclass;
  v_delete_action "char";
begin
  foreach v_table in array array[
    'public.restaurant_stats'::regclass,
    'public.restaurant_monthly_analytics'::regclass,
    'private.public_analytics_dedup'::regclass
  ] loop
    select c.confdeltype
      into v_delete_action
    from pg_catalog.pg_constraint c
    where c.contype = 'f'
      and c.conrelid = v_table
      and c.confrelid = 'public.restaurants'::regclass;

    if not found or v_delete_action <> 'c' then
      raise exception 'Tenant usage table % must cascade when its restaurant is deleted.', v_table;
    end if;
  end loop;
end;
$test$;

do $test$
declare
  v_definition text := pg_catalog.pg_get_functiondef(
    'public.get_super_admin_storage_usage()'::regprocedure
  );
begin
  if position('unassigned_media_bytes' in v_definition) = 0 then
    raise exception 'Storage usage report must expose orphaned media separately for cleanup review.';
  end if;
  if position('from public.restaurants r' in lower(v_definition)) = 0 then
    raise exception 'Per-restaurant usage must be derived from currently registered restaurants only.';
  end if;
end;
$test$;
