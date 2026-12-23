-- Staff invitation accounts are auto-confirmed server-side, but remain pending
-- until the restaurant owner approves them in the staff management screen.
create or replace function public.accept_restaurant_staff_invite(p_token text)
returns text language plpgsql security definer
set search_path = pg_catalog, public, private, auth, extensions
as $$
declare
  v_user_id uuid := auth.uid();
  v_email text;
  v_invite public.restaurant_staff_invites%rowtype;
  v_owner_id uuid;
  v_slug text;
  v_status text;
begin
  if v_user_id is null then raise exception 'سجل الدخول أولاً لإرسال طلب الانضمام'; end if;
  if p_token is null or length(p_token) <> 64 or p_token !~ '^[0-9a-f]{64}$' then raise exception 'رابط الدعوة غير صالح'; end if;
  select email into v_email from auth.users where id = v_user_id;
  if coalesce(trim(v_email), '') = '' then raise exception 'تعذر قراءة البريد المرتبط بالحساب'; end if;
  select * into v_invite from public.restaurant_staff_invites
    where token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex') for update;
  if not found then raise exception 'الدعوة غير موجودة أو غير صالحة'; end if;
  select owner_id, slug into v_owner_id, v_slug from public.restaurants where id = v_invite.restaurant_id;
  if not found then raise exception 'المطعم المرتبط بالدعوة لم يعد موجوداً'; end if;
  if v_owner_id = v_user_id then raise exception 'حساب المالك لا يمكن إضافته كموظف'; end if;
  if v_invite.used_at is not null then
    if v_invite.used_by = v_user_id and exists(select 1 from public.restaurant_staff_signup_requests where restaurant_id=v_invite.restaurant_id and user_id=v_user_id) then return v_slug; end if;
    raise exception 'تم استخدام رابط الدعوة مسبقاً';
  end if;
  if v_invite.revoked_at is not null then raise exception 'تم إلغاء هذه الدعوة'; end if;
  if v_invite.expires_at <= now() then raise exception 'انتهت صلاحية الدعوة؛ اطلب رابطاً جديداً'; end if;
  if exists(select 1 from public.restaurant_staff where restaurant_id=v_invite.restaurant_id and user_id=v_user_id and is_active) then raise exception 'هذا الحساب عضو فعال في المطعم مسبقاً'; end if;
  if v_invite.branch_id is not null and not exists(select 1 from public.restaurant_branches where id=v_invite.branch_id and restaurant_id=v_invite.restaurant_id and is_active) then raise exception 'الفرع المرتبط بالدعوة لم يعد فعالاً'; end if;

  v_status := public.submit_my_staff_signup_request(v_slug);
  update public.restaurant_staff_signup_requests set role=v_invite.role, branch_id=v_invite.branch_id, updated_at=now()
    where restaurant_id=v_invite.restaurant_id and user_id=v_user_id;
  update public.restaurant_staff_invites set used_by=v_user_id, used_at=now()
    where id=v_invite.id and used_at is null and revoked_at is null;
  return v_slug;
end;
$$;
revoke all on function public.accept_restaurant_staff_invite(text) from public, anon;
grant execute on function public.accept_restaurant_staff_invite(text) to authenticated;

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
  if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لمراجعة طلب الموظف'; end if;
  if v_req.status <> 'pending' then raise exception 'تمت مراجعة هذا الطلب مسبقاً'; end if;
  if p_decision='reject' then
    update public.restaurant_staff_signup_requests set status='rejected',reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now() where id=p_request_id;
    return;
  end if;
  if p_decision <> 'approve' then raise exception 'قرار المراجعة غير صالح'; end if;
  if p_role not in ('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة'; end if;
  if v_req.user_id=v_owner then raise exception 'لا يمكن إضافة المالك كموظف'; end if;
  if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=v_req.restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح'; end if;
  select max_staff into v_limit from private.restaurant_plan_resource_limits(v_req.restaurant_id);
  select count(*) into v_count from public.restaurant_staff where restaurant_id=v_req.restaurant_id and is_active and user_id<>v_req.user_id;
  if v_limit is not null and v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit; end if;
  insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active)
    values(v_req.restaurant_id,v_req.user_id,p_branch_id,p_role,true)
    on conflict(restaurant_id,user_id) do update set branch_id=excluded.branch_id,role=excluded.role,is_active=true,updated_at=now();
  update public.restaurant_staff_signup_requests set status='approved',role=p_role,branch_id=p_branch_id,reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now() where id=p_request_id;
end;
$$;
revoke all on function public.review_restaurant_staff_signup_request(uuid,text,text,uuid) from public, anon;
grant execute on function public.review_restaurant_staff_signup_request(uuid,text,text,uuid) to authenticated;
