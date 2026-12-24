-- Keep invited staff requests pending until the restaurant owner decides.
-- The restaurant owner chooses the final role when approving; branch scope stays invitation-bound.

drop function if exists public.get_restaurant_staff_signup_requests(uuid);

create function public.get_restaurant_staff_signup_requests(p_restaurant_id uuid)
returns table(id uuid, full_name text, email text, created_at timestamptz, role text, branch_id uuid, branch_name text)
language plpgsql stable security definer
set search_path = pg_catalog, public, private
as $$
begin
  if not private.is_restaurant_owner_or_admin(p_restaurant_id) then
    raise exception 'غير مخول لعرض طلبات الموظفين';
  end if;
  return query
    select q.id,coalesce(nullif(trim(u.raw_user_meta_data->>'full_name'),''),split_part(u.email,'@',1)),q.email,q.created_at,q.role,q.branch_id,b.name
    from public.restaurant_staff_signup_requests q
    join auth.users u on u.id=q.user_id
    left join public.restaurant_branches b on b.id=q.branch_id and b.restaurant_id=q.restaurant_id
    where q.restaurant_id=p_restaurant_id and q.status='pending'
    order by q.created_at asc;
end;
$$;
revoke all on function public.get_restaurant_staff_signup_requests(uuid) from public, anon;
grant execute on function public.get_restaurant_staff_signup_requests(uuid) to authenticated;

create or replace function public.review_restaurant_staff_signup_request(
  p_request_id uuid, p_decision text, p_role text default null, p_branch_id uuid default null
)
returns void language plpgsql security definer
set search_path = pg_catalog, public, private, auth
as $$
declare
  v_req public.restaurant_staff_signup_requests%rowtype;
  v_owner uuid;
  v_count integer;
  v_limit integer;
begin
  select * into v_req from public.restaurant_staff_signup_requests where id=p_request_id for update;
  if not found then raise exception 'طلب الموظف غير موجود'; end if;
  select owner_id into v_owner from public.restaurants where id=v_req.restaurant_id;
  if v_owner is distinct from auth.uid() then raise exception 'قرار قبول أو رفض الموظف متاح لصاحب المطعم فقط'; end if;
  if v_req.status <> 'pending' then raise exception 'تمت مراجعة هذا الطلب مسبقاً'; end if;

  if p_decision='reject' then
    update public.restaurant_staff_signup_requests
    set status='rejected',reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now()
    where id=p_request_id;
    return;
  end if;
  if p_decision <> 'approve' then raise exception 'قرار المراجعة غير صالح'; end if;

  -- The owner chooses the final role at approval. Branch scope remains invitation-bound.
  if p_role not in ('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة'; end if;
  if v_req.user_id=v_owner then raise exception 'لا يمكن إضافة المالك كموظف'; end if;
  if v_req.branch_id is not null and not exists(
    select 1 from public.restaurant_branches where id=v_req.branch_id and restaurant_id=v_req.restaurant_id and is_active
  ) then raise exception 'الفرع المرتبط بالدعوة لم يعد فعالاً'; end if;

  select max_staff into v_limit from private.restaurant_plan_resource_limits(v_req.restaurant_id);
  select count(*) into v_count from public.restaurant_staff
  where restaurant_id=v_req.restaurant_id and is_active and user_id<>v_req.user_id;
  if v_limit is not null and v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit; end if;

  insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active)
  values(v_req.restaurant_id,v_req.user_id,v_req.branch_id,p_role,true)
  on conflict(restaurant_id,user_id) do update
    set branch_id=excluded.branch_id,role=excluded.role,is_active=true,updated_at=now();

  update public.restaurant_staff_signup_requests
  set status='approved',role=p_role,reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now()
  where id=p_request_id;
end;
$$;
revoke all on function public.review_restaurant_staff_signup_request(uuid,text,text,uuid) from public, anon;
grant execute on function public.review_restaurant_staff_signup_request(uuid,text,text,uuid) to authenticated;
