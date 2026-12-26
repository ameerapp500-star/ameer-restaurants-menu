drop trigger if exists restaurant_branches_keep_main on public.restaurant_branches;
create or replace function private.keep_main_branch_when_deactivated()
returns trigger language plpgsql security definer set search_path='pg_catalog','public'
as $$
declare v_next uuid;
begin
 if old.is_main and old.is_active and not new.is_active then
   select id into v_next from public.restaurant_branches
   where restaurant_id=new.restaurant_id and id<>new.id and is_active
   order by created_at,id limit 1;
   if v_next is not null then update public.restaurant_branches set is_main=true where id=v_next; end if;
 end if;
 return new;
end;
$$;
create trigger restaurant_branches_keep_main after update of is_active on public.restaurant_branches
for each row execute function private.keep_main_branch_when_deactivated();

create or replace function private.staff_scope_matches_order(p_restaurant_id uuid,p_scope text,p_branch_id uuid,p_order_branch_id uuid)
returns boolean language sql stable security definer set search_path='pg_catalog','public','private'
as $$
 select case when p_scope='all' then true
 when p_scope='main' then p_order_branch_id is null or p_order_branch_id is not distinct from private.restaurant_main_branch_id(p_restaurant_id)
 when p_scope='specific' then p_branch_id is not null and p_order_branch_id is not distinct from p_branch_id
 else false end
$$;

create or replace function public.submit_my_staff_signup_request(p_restaurant_slug text)
returns text language plpgsql security definer set search_path='pg_catalog','public','auth'
as $$
declare v_restaurant_id uuid;v_email text;v_status text;
begin
 if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً';end if;
 select email into v_email from auth.users where id=auth.uid();
 select id into v_restaurant_id from public.restaurants where slug=lower(trim(p_restaurant_slug)) limit 1;
 if v_restaurant_id is null then raise exception 'المطعم غير موجود أو رابط التسجيل غير صحيح';end if;
 if exists(select 1 from public.restaurants where id=v_restaurant_id and owner_id=auth.uid()) then raise exception 'حساب المالك لا يمكنه طلب الانضمام كموظف';end if;
 insert into public.restaurant_staff_signup_requests(restaurant_id,user_id,email) values(v_restaurant_id,auth.uid(),coalesce(v_email,''))
 on conflict(restaurant_id,user_id) do update set
 email=excluded.email,
 status=case when public.restaurant_staff_signup_requests.status='rejected' then 'pending' else public.restaurant_staff_signup_requests.status end,
 role=case when public.restaurant_staff_signup_requests.status='rejected' then null else public.restaurant_staff_signup_requests.role end,
 branch_id=case when public.restaurant_staff_signup_requests.status='rejected' then null else public.restaurant_staff_signup_requests.branch_id end,
 branch_scope=case when public.restaurant_staff_signup_requests.status='rejected' then 'all' else public.restaurant_staff_signup_requests.branch_scope end,
 reviewed_by=case when public.restaurant_staff_signup_requests.status='rejected' then null else public.restaurant_staff_signup_requests.reviewed_by end,
 reviewed_at=case when public.restaurant_staff_signup_requests.status='rejected' then null else public.restaurant_staff_signup_requests.reviewed_at end,
 updated_at=now()
 returning status into v_status;
 return v_status;
end;
$$;
notify pgrst,'reload schema';