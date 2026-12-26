create or replace function private.assert_staff_scope_branch_limit(p_restaurant_id uuid)
returns void language plpgsql stable security definer set search_path='pg_catalog','public','private'
as $$
declare v_limit integer;v_count integer;
begin
 select max_branches into v_limit from private.restaurant_plan_resource_limits(p_restaurant_id);
 select count(*) into v_count from public.restaurant_branches where restaurant_id=p_restaurant_id and is_active;
 if v_limit is not null and v_count>v_limit then
   raise exception 'عدد الفروع النشطة (%) يتجاوز حد باقتك الحالي (%). عالج الفروع أولاً قبل تعيين نطاق الموظف.',v_count,v_limit;
 end if;
end;
$$;
create or replace function public.create_restaurant_staff_invite(p_restaurant_id uuid,p_role text,p_branch_scope text,p_branch_id uuid)
returns text language plpgsql security definer set search_path='pg_catalog','public','private','auth','extensions'
as $$
declare v_token text;v_limit integer;v_count integer;
begin
 if auth.uid() is null or not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'إنشاء دعوات الموظفين متاح لصاحب المطعم والإدارة العليا فقط';end if;
 perform private.assert_staff_scope_branch_limit(p_restaurant_id);
 if p_role not in('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة';end if;
 if p_branch_scope not in('all','main','specific') then raise exception 'نطاق الفروع غير صالح';end if;
 if p_role='menu_editor' and p_branch_scope<>'all' then raise exception 'إدارة المنيو مشتركة على مستوى المطعم؛ اختر كل الفروع لهذا الدور';end if;
 if (p_branch_scope='specific')<>(p_branch_id is not null) then raise exception 'حدد فرعاً واحداً فقط عند اختيار فرع محدد';end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=p_restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح أو غير فعال';end if;
 if p_branch_scope='main' and exists(select 1 from public.restaurant_branches where restaurant_id=p_restaurant_id and is_active) and private.restaurant_main_branch_id(p_restaurant_id) is null then raise exception 'عيّن الفرع الرئيسي أولاً';end if;
 select max_staff into v_limit from private.restaurant_plan_resource_limits(p_restaurant_id);select count(*) into v_count from public.restaurant_staff where restaurant_id=p_restaurant_id and is_active;
 if v_limit is not null and v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit;end if;
 v_token:=encode(extensions.gen_random_bytes(32),'hex');
 insert into public.restaurant_staff_invites(restaurant_id,token_hash,role,branch_id,branch_scope,created_by,expires_at) values(p_restaurant_id,encode(extensions.digest(v_token,'sha256'),'hex'),p_role,p_branch_id,p_branch_scope,auth.uid(),now()+interval '48 hours');
 return v_token;
end $$;

create or replace function public.update_restaurant_staff_invite_scope(p_token text,p_branch_scope text,p_branch_id uuid)
returns void language plpgsql security definer set search_path='pg_catalog','public','private','extensions'
as $$
declare v public.restaurant_staff_invites%rowtype;
begin
 if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً';end if;
 if p_token is null or length(p_token)<>64 or p_token !~ '^[0-9a-f]{64}$' then raise exception 'رمز الدعوة غير صالح';end if;
 if p_branch_scope not in('all','main','specific') or ((p_branch_scope='specific')<>(p_branch_id is not null)) then raise exception 'نطاق الفروع غير صالح';end if;
 select * into v from public.restaurant_staff_invites where token_hash=encode(extensions.digest(p_token,'sha256'),'hex') for update;
 if not found then raise exception 'الدعوة غير موجودة';end if;
 if not private.is_restaurant_owner_or_admin(v.restaurant_id) then raise exception 'غير مخول لتعديل الدعوة';end if;
 if v.used_at is not null or v.revoked_at is not null or v.expires_at<=now() then raise exception 'لا يمكن تعديل دعوة مستخدمة أو ملغاة أو منتهية';end if;
 perform private.assert_staff_scope_branch_limit(v.restaurant_id);
 if v.role='menu_editor' and p_branch_scope<>'all' then raise exception 'إدارة المنيو مشتركة على مستوى المطعم؛ اختر كل الفروع لهذا الدور';end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=v.restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح أو غير فعال';end if;
 if p_branch_scope='main' and exists(select 1 from public.restaurant_branches where restaurant_id=v.restaurant_id and is_active) and private.restaurant_main_branch_id(v.restaurant_id) is null then raise exception 'عيّن الفرع الرئيسي أولاً';end if;
 update public.restaurant_staff_invites set branch_scope=p_branch_scope,branch_id=p_branch_id where id=v.id and used_at is null and revoked_at is null and expires_at>now();
end $$;

create or replace function public.review_restaurant_staff_signup_request(p_request_id uuid,p_decision text,p_role text,p_branch_scope text,p_branch_id uuid)
returns void language plpgsql security definer set search_path='pg_catalog','public','private','auth'
as $$
declare v_req public.restaurant_staff_signup_requests%rowtype;v_owner uuid;v_count integer;v_limit integer;
begin
 select * into v_req from public.restaurant_staff_signup_requests where id=p_request_id for update;if not found then raise exception 'طلب الموظف غير موجود';end if;
 select owner_id into v_owner from public.restaurants where id=v_req.restaurant_id;if v_owner is distinct from auth.uid() then raise exception 'قرار قبول أو رفض الموظف متاح لصاحب المطعم فقط';end if;
 if v_req.status<>'pending' then raise exception 'تمت مراجعة هذا الطلب مسبقاً';end if;
 if p_decision='reject' then update public.restaurant_staff_signup_requests set status='rejected',reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now() where id=p_request_id;return;end if;
 if p_decision<>'approve' then raise exception 'قرار المراجعة غير صالح';end if;
 perform private.assert_staff_scope_branch_limit(v_req.restaurant_id);
 if p_role not in('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة';end if;
 if p_branch_scope not in('all','main','specific') or ((p_branch_scope='specific')<>(p_branch_id is not null)) then raise exception 'نطاق الفروع غير صالح';end if;
 if p_role='menu_editor' and p_branch_scope<>'all' then raise exception 'إدارة المنيو مشتركة على مستوى المطعم؛ اختر كل الفروع لهذا الدور';end if;
 if v_req.user_id=v_owner then raise exception 'لا يمكن إضافة المالك كموظف';end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=v_req.restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح أو غير فعال';end if;
 if p_branch_scope='main' and exists(select 1 from public.restaurant_branches where restaurant_id=v_req.restaurant_id and is_active) and private.restaurant_main_branch_id(v_req.restaurant_id) is null then raise exception 'عيّن الفرع الرئيسي أولاً';end if;
 select max_staff into v_limit from private.restaurant_plan_resource_limits(v_req.restaurant_id);select count(*) into v_count from public.restaurant_staff where restaurant_id=v_req.restaurant_id and is_active and user_id<>v_req.user_id;
 if v_limit is not null and v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit;end if;
 insert into public.restaurant_staff(restaurant_id,user_id,branch_id,branch_scope,role,is_active) values(v_req.restaurant_id,v_req.user_id,p_branch_id,p_branch_scope,p_role,true)
 on conflict(restaurant_id,user_id) do update set branch_id=excluded.branch_id,branch_scope=excluded.branch_scope,role=excluded.role,is_active=true,updated_at=now();
 update public.restaurant_staff_signup_requests set status='approved',role=p_role,branch_id=p_branch_id,branch_scope=p_branch_scope,reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now() where id=p_request_id;
end $$;

create or replace function public.update_restaurant_staff_access(p_staff_id uuid,p_role text,p_branch_scope text,p_branch_id uuid,p_permissions jsonb)
returns void language plpgsql security definer set search_path='pg_catalog','public','private','auth'
as $$
declare v_staff public.restaurant_staff%rowtype;v_owner uuid;v_allowed text[];v_valid constant text[]:=array['t-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches','t-delivery','t-coupons','t-loyalty','t-offers','t-panel-theme','t-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items','t-seasonal']::text[];
begin
 select * into v_staff from public.restaurant_staff where id=p_staff_id for update;if not found then raise exception 'الموظف غير موجود';end if;
 select owner_id into v_owner from public.restaurants where id=v_staff.restaurant_id;if v_owner is distinct from(select auth.uid()) and not public.is_super_admin() then raise exception 'غير مخول لتعديل صلاحيات الموظف';end if;
 perform private.assert_staff_scope_branch_limit(v_staff.restaurant_id);
 if p_role is null or p_role not in('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة';end if;
 if p_branch_scope not in('all','main','specific') or ((p_branch_scope='specific')<>(p_branch_id is not null)) then raise exception 'نطاق الفروع غير صالح';end if;
 if p_role='menu_editor' and p_branch_scope<>'all' then raise exception 'إدارة المنيو مشتركة على مستوى المطعم؛ اختر كل الفروع لهذا الدور';end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=v_staff.restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح';end if;
 if p_branch_scope='main' and exists(select 1 from public.restaurant_branches where restaurant_id=v_staff.restaurant_id and is_active) and private.restaurant_main_branch_id(v_staff.restaurant_id) is null then raise exception 'عيّن الفرع الرئيسي أولاً';end if;
 if p_role='manager' then
  if p_permissions is null or jsonb_typeof(p_permissions)<>'array' or jsonb_array_length(p_permissions)=0 then raise exception 'حدد قسماً واحداً على الأقل';end if;
  select coalesce(array_agg(distinct p.tab order by p.tab),array[]::text[]) into v_allowed from jsonb_array_elements_text(p_permissions) as p(tab);
  if coalesce(cardinality(v_allowed),0)=0 then raise exception 'حدد صلاحية قسم صحيحاً واحداً على الأقل';end if;
  if exists(select 1 from unnest(v_allowed) as g(tab) where not(g.tab=any(v_valid))) then raise exception 'توجد صلاحية قسم غير معتمدة';end if;
  if 't-kitchen'=any(v_allowed) and not('t-orders'=any(v_allowed)) then raise exception 'صلاحية المطبخ تتطلب صلاحية الطلبات';end if;
 else select private.staff_default_sections(p_role) into v_allowed;end if;
 update public.restaurant_staff set role=p_role,branch_id=p_branch_id,branch_scope=p_branch_scope,updated_at=now() where id=p_staff_id and restaurant_id=v_staff.restaurant_id;
 insert into public.restaurant_staff_permissions(restaurant_id,staff_id,allowed_sections,updated_by,updated_at) values(v_staff.restaurant_id,p_staff_id,v_allowed,(select auth.uid()),now())
 on conflict(staff_id) do update set restaurant_id=excluded.restaurant_id,allowed_sections=excluded.allowed_sections,updated_by=excluded.updated_by,updated_at=excluded.updated_at;
end $$;

revoke all on function public.create_restaurant_staff_invite(uuid,text,text,uuid) from public,anon;
grant execute on function public.create_restaurant_staff_invite(uuid,text,text,uuid) to authenticated;
revoke all on function public.update_restaurant_staff_invite_scope(text,text,uuid) from public,anon;
grant execute on function public.update_restaurant_staff_invite_scope(text,text,uuid) to authenticated;
revoke all on function public.review_restaurant_staff_signup_request(uuid,text,text,text,uuid) from public,anon;
grant execute on function public.review_restaurant_staff_signup_request(uuid,text,text,text,uuid) to authenticated;
revoke all on function public.update_restaurant_staff_access(uuid,text,text,uuid,jsonb) from public,anon;
grant execute on function public.update_restaurant_staff_access(uuid,text,text,uuid,jsonb) to authenticated;
revoke all on function public.set_restaurant_main_branch(uuid,uuid) from public,anon;
grant execute on function public.set_restaurant_main_branch(uuid,uuid) to authenticated;
revoke all on function public.get_restaurant_staff(uuid) from public,anon;
grant execute on function public.get_restaurant_staff(uuid) to authenticated;
revoke all on function public.get_restaurant_staff_signup_requests(uuid) from public,anon;
grant execute on function public.get_restaurant_staff_signup_requests(uuid) to authenticated;
notify pgrst,'reload schema';