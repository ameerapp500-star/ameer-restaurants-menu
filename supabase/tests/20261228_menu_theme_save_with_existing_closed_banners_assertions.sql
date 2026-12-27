-- Read-only regression assertions for menu/theme saves when banner data is unchanged.
do $$
declare
  v_definition text;
  v_storage_definition text;
begin
  if not exists (
    select 1 from pg_trigger
    where tgname = 'enforce_closed_screen_banner_premium'
      and tgrelid = 'public.restaurant_menus'::regclass
      and not tgisinternal
  ) then
    raise exception 'FAIL: closed-screen banner access trigger is missing';
  end if;

  select pg_get_functiondef('private.enforce_closed_screen_banner_access()'::regprocedure)
    into v_definition;

  if position('tg_op = ''UPDATE''' in v_definition) = 0
     or position('is not distinct from' in lower(v_definition)) = 0
     or position('old.data' in lower(v_definition)) = 0 then
    raise exception 'FAIL: unchanged banner data is not exempted from menu/theme saves';
  end if;

  if position('v_plan not in (''premium'', ''trial'')' in v_definition) = 0
     or position('v_status is distinct from ''active''' in v_definition) = 0
     or position('v_payment_status is distinct from ''paid''' in v_definition) = 0
     or position('v_expires' in v_definition) = 0 then
    raise exception 'FAIL: trial/Premium banner entitlement checks were not preserved';
  end if;

  if position('jsonb_array_length(v_banners) > 50' in v_definition) = 0
     or position('بيانات أحد بنرات الإغلاق غير صالحة' in v_definition) = 0 then
    raise exception 'FAIL: closed-screen banner validation or count limit was removed';
  end if;

  if not exists (
    select 1 from pg_trigger
    where tgname = 'enforce_closed_banner_storage_premium'
      and tgrelid = 'storage.objects'::regclass
      and not tgisinternal
  ) then
    raise exception 'FAIL: Premium/trial storage upload guard is missing';
  end if;

  select pg_get_functiondef('private.enforce_closed_banner_storage_access()'::regprocedure)
    into v_storage_definition;
  if position('v_plan is distinct from ''premium''' in v_storage_definition) = 0
     or position('v_plan is distinct from ''trial''' in v_storage_definition) = 0
     or position('v_payment_status is distinct from ''paid''' in v_storage_definition) = 0 then
    raise exception 'FAIL: closed-banner storage entitlement guard is missing';
  end if;

  raise notice 'PASS: unchanged banner configuration can accompany menu/theme saves; banner edits and uploads remain entitlement-guarded.';
end;
$$;
