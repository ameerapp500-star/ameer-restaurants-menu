-- Delete the complete pending staff signup request record and all data stored on that request row.
-- Deliberately preserve auth.users and restaurant_staff membership records.
create or replace function public.delete_restaurant_staff_signup_request(
  p_request_id uuid
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, private, auth
as $$
declare
  v_restaurant_id uuid;
  v_status text;
  v_owner uuid;
begin
  select restaurant_id, status
    into v_restaurant_id, v_status
  from public.restaurant_staff_signup_requests
  where id = p_request_id
  for update;

  if not found then
    raise exception 'طلب الانضمام غير موجود';
  end if;

  select owner_id into v_owner
  from public.restaurants
  where id = v_restaurant_id;

  if v_owner is distinct from auth.uid() then
    raise exception 'حذف طلبات الانضمام متاح لصاحب المطعم فقط';
  end if;

  if v_status is distinct from 'pending' then
    raise exception 'يمكن حذف طلبات الانضمام المعلقة فقط';
  end if;

  delete from public.restaurant_staff_signup_requests
  where id = p_request_id
    and restaurant_id = v_restaurant_id
    and status = 'pending';
end;
$$;

revoke all on function public.delete_restaurant_staff_signup_request(uuid) from public, anon;
grant execute on function public.delete_restaurant_staff_signup_request(uuid) to authenticated;
