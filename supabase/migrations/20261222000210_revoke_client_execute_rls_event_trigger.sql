begin;
do $block$
begin
  if not exists (select 1 from pg_event_trigger where evtname='ensure_rls') then
    execute 'create event trigger ensure_rls on ddl_command_end execute function public.rls_auto_enable()';
  end if;
end
$block$;
revoke all on function public.rls_auto_enable() from public,anon,authenticated;
commit;
