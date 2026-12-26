create or replace function private.clear_deactivated_main_branch()
returns trigger language plpgsql security definer set search_path='pg_catalog','public'
as $$
begin
 if old.is_main and old.is_active and not new.is_active then
   update public.restaurant_branches set is_main=false where id=new.id;
 end if;
 return new;
end;
$$;
drop trigger if exists restaurant_branches_clear_deactivated_main on public.restaurant_branches;
create trigger restaurant_branches_clear_deactivated_main after update of is_active on public.restaurant_branches
for each row execute function private.clear_deactivated_main_branch();
notify pgrst,'reload schema';