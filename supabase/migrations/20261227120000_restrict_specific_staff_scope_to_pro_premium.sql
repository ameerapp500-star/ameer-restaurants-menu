-- Restrict assigning a staff member to one specific branch to Pro and Premium plans.
create or replace function private.enforce_staff_specific_scope_plan()
returns trigger
language plpgsql
security definer
set search_path = 'pg_catalog', 'public', 'private'
as $$
declare
  v_plan text;
begin
  if new.branch_scope = 'specific' then
    select l.plan_type into v_plan
    from private.plan_limits_for_restaurant(new.restaurant_id) l;

    if coalesce(v_plan, 'trial') not in ('pro', 'premium') then
      raise exception 'خيار فرع محدد متاح في الباقتين الاحترافية والمميزة فقط.';
    end if;
  end if;

  return new;
end;
$$;

drop trigger if exists restaurant_staff_specific_scope_plan on public.restaurant_staff;
create trigger restaurant_staff_specific_scope_plan
before insert or update of branch_scope, branch_id on public.restaurant_staff
for each row execute function private.enforce_staff_specific_scope_plan();

drop trigger if exists restaurant_staff_invites_specific_scope_plan on public.restaurant_staff_invites;
create trigger restaurant_staff_invites_specific_scope_plan
before insert or update of branch_scope, branch_id on public.restaurant_staff_invites
for each row execute function private.enforce_staff_specific_scope_plan();

drop trigger if exists restaurant_staff_signup_requests_specific_scope_plan on public.restaurant_staff_signup_requests;
create trigger restaurant_staff_signup_requests_specific_scope_plan
before insert or update of branch_scope, branch_id on public.restaurant_staff_signup_requests
for each row execute function private.enforce_staff_specific_scope_plan();

revoke all on function private.enforce_staff_specific_scope_plan() from public, anon, authenticated;
