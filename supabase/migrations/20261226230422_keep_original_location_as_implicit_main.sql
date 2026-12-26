drop trigger if exists restaurant_branches_first_main on public.restaurant_branches;
drop function if exists private.set_first_branch_as_main();
drop trigger if exists restaurant_branches_keep_main on public.restaurant_branches;
drop function if exists private.keep_main_branch_when_deactivated();

create or replace function public.set_restaurant_main_branch(p_restaurant_id uuid,p_branch_id uuid)
returns void language plpgsql security definer set search_path='pg_catalog','public','private'
as $$
begin
 if auth.uid() is null or not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لتغيير الفرع الرئيسي';end if;
 if p_branch_id is null then
   update public.restaurant_branches set is_main=false where restaurant_id=p_restaurant_id and is_main;
   return;
 end if;
 if not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=p_restaurant_id and is_active) then
   raise exception 'الفرع الرئيسي يجب أن يكون فرعاً نشطاً تابعاً للمطعم';
 end if;
 update public.restaurant_branches set is_main=false where restaurant_id=p_restaurant_id and is_main;
 update public.restaurant_branches set is_main=true where id=p_branch_id and restaurant_id=p_restaurant_id;
end
$$;
revoke all on function public.set_restaurant_main_branch(uuid,uuid) from public,anon;
grant execute on function public.set_restaurant_main_branch(uuid,uuid) to authenticated;
notify pgrst,'reload schema';