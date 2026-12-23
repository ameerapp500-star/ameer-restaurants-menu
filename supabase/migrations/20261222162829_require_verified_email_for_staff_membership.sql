
create or replace function public.add_restaurant_staff_by_email(p_restaurant_id uuid,p_email text,p_role text,p_branch_id uuid default null)
returns uuid language plpgsql security definer set search_path=pg_catalog,public,private,auth as $$
declare v_user uuid;v_owner uuid;v_count integer;v_limit integer;v_id uuid;
begin
 select owner_id into v_owner from public.restaurants where id=p_restaurant_id;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then raise exception 'غير مخول لإضافة موظفين';end if;
 if p_role not in('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة';end if;
 if p_email is null or length(trim(p_email))<5 or length(trim(p_email))>254 then raise exception 'البريد الإلكتروني غير صالح';end if;
 select id into v_user from auth.users where lower(email)=lower(trim(p_email)) and email_confirmed_at is not null limit 1;
 if v_user is null then raise exception 'هذا البريد غير مسجل أو لم يتم تأكيده بعد. يجب على الموظف إنشاء الحساب وتأكيد البريد أولاً.';end if;
 if v_user=v_owner then raise exception 'لا يمكن إضافة المالك كموظف';end if;
 select max_staff into v_limit from private.restaurant_plan_resource_limits(p_restaurant_id);
 select count(*) into v_count from public.restaurant_staff where restaurant_id=p_restaurant_id and is_active and user_id<>v_user;
 if v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit;end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=p_restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح';end if;
 insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active) values(p_restaurant_id,v_user,p_branch_id,p_role,true)
 on conflict(restaurant_id,user_id) do update set branch_id=excluded.branch_id,role=excluded.role,is_active=true returning id into v_id;
 return v_id;
end;$$;
revoke all on function public.add_restaurant_staff_by_email(uuid,text,text,uuid) from public,anon;
grant execute on function public.add_restaurant_staff_by_email(uuid,text,text,uuid) to authenticated;

