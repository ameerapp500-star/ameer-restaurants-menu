-- Static regression assertions for the super-admin clear-restaurant-data action.
-- Run against a disposable QA database; this file performs no writes.
do $test$
declare
  v_definition text := pg_catalog.pg_get_functiondef(
    'public.clear_restaurant_data_for_super_admin(uuid)'::regprocedure
  );
begin
  if position('service_role_required' in v_definition) = 0 then
    raise exception 'Clear-data RPC must require service_role.';
  end if;
  if position('update public.restaurants' in lower(v_definition)) = 0 then
    raise exception 'Clear-data RPC must preserve and reset the restaurant record.';
  end if;
  if position('delete from auth.users' in lower(v_definition)) > 0 then
    raise exception 'Clear-data RPC must never delete Auth users.';
  end if;
  if position('delete from public.restaurant_orders' in lower(v_definition)) = 0
     or position('delete from public.restaurant_menus' in lower(v_definition)) = 0
     or position('delete from public.subscriptions' in lower(v_definition)) = 0
     or position('delete from public.restaurant_staff' in lower(v_definition)) = 0 then
    raise exception 'Clear-data RPC is missing required tenant data cleanup.';
  end if;
  if position('delete from public.restaurants' in lower(v_definition)) > 0 then
    raise exception 'Clear-data RPC must not delete the restaurant itself.';
  end if;
end;
$test$;

do $test$
declare
  v_acl text;
begin
  select pg_catalog.pg_get_function_result(p.oid)
    into v_acl
  from pg_catalog.pg_proc p
  where p.oid = 'public.clear_restaurant_data_for_super_admin(uuid)'::regprocedure;
  if v_acl <> 'jsonb' then
    raise exception 'Clear-data RPC must return a structured jsonb result.';
  end if;
end;
$test$;
