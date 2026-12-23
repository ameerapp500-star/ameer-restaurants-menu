create or replace function public.submit_my_staff_signup_request(p_restaurant_slug text)
returns text
language plpgsql security definer
set search_path = pg_catalog, public, auth
as $$
declare v_restaurant_id uuid; v_email text; v_status text;
begin
  if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً'; end if;
  select email into v_email from auth.users where id=auth.uid();
  select id into v_restaurant_id from public.restaurants where slug=lower(trim(p_restaurant_slug)) limit 1;
  if v_restaurant_id is null then raise exception 'المطعم غير موجود أو رابط التسجيل غير صحيح'; end if;
  if exists(select 1 from public.restaurants where id=v_restaurant_id and owner_id=auth.uid()) then
    raise exception 'حساب المالك لا يمكنه طلب الانضمام كموظف';
  end if;
  insert into public.restaurant_staff_signup_requests(restaurant_id,user_id,email)
    values(v_restaurant_id,auth.uid(),coalesce(v_email,''))
    on conflict(restaurant_id,user_id) do update
      set email=excluded.email,
          status=case when public.restaurant_staff_signup_requests.status='rejected' then 'pending' else public.restaurant_staff_signup_requests.status end,
          role=case when public.restaurant_staff_signup_requests.status='rejected' then null else public.restaurant_staff_signup_requests.role end,
          branch_id=case when public.restaurant_staff_signup_requests.status='rejected' then null else public.restaurant_staff_signup_requests.branch_id end,
          reviewed_by=case when public.restaurant_staff_signup_requests.status='rejected' then null else public.restaurant_staff_signup_requests.reviewed_by end,
          reviewed_at=case when public.restaurant_staff_signup_requests.status='rejected' then null else public.restaurant_staff_signup_requests.reviewed_at end,
          updated_at=now()
    returning status into v_status;
  return v_status;
end;
$$;
revoke all on function public.submit_my_staff_signup_request(text) from public, anon;
grant execute on function public.submit_my_staff_signup_request(text) to authenticated;

