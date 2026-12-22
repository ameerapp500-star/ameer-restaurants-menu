begin;

alter table public.restaurants
  add column if not exists is_published boolean not null default false;

update public.restaurants
set is_published = false
where slug = 'ameer-test' and is_published is distinct from false;

create or replace function public.get_public_restaurant_status(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, pg_temp
as $function$
  select exists (
    select 1
    from public.restaurants r
    join public.subscriptions s on s.restaurant_id = r.id
    where r.id = p_restaurant_id
      and r.is_published is true
      and s.status = 'active'
      and coalesce(
        case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end,
        s.expires_at
      ) > now()
      and (s.plan_type = 'trial' or s.payment_status = 'paid')
  );
$function$;

do $block$
declare
  t record;
begin
  for t in
    select c.oid::regclass as table_name
    from pg_class c
    join pg_namespace n on n.oid = c.relnamespace
    where n.nspname = 'public' and c.relkind in ('r','p')
  loop
    execute format(
      'revoke truncate, references, trigger, maintain on table %s from anon, authenticated',
      t.table_name
    );
  end loop;
end
$block$;

alter default privileges for role postgres in schema public
  revoke truncate, references, trigger, maintain on tables from anon, authenticated;

commit;
