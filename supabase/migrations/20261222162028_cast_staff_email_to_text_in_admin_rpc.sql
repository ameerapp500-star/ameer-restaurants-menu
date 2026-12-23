
create or replace function public.get_restaurant_staff(p_restaurant_id uuid)
returns table(id uuid,email text,role text,branch_id uuid,is_active boolean)
language plpgsql stable security definer set search_path=pg_catalog,public,auth,private
as $$
begin
 if not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لعرض الموظفين'; end if;
 return query select s.id,u.email::text,s.role,s.branch_id,s.is_active
 from public.restaurant_staff s join auth.users u on u.id=s.user_id
 where s.restaurant_id=p_restaurant_id order by s.created_at;
end;
$$;
revoke all on function public.get_restaurant_staff(uuid) from public,anon;
grant execute on function public.get_restaurant_staff(uuid) to authenticated;

