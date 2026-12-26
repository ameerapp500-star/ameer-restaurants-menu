alter table public.restaurant_branches add column if not exists is_main boolean not null default false;
alter table public.restaurant_staff add column if not exists branch_scope text not null default 'all';
alter table public.restaurant_staff_invites add column if not exists branch_scope text not null default 'all';
alter table public.restaurant_staff_signup_requests add column if not exists branch_scope text not null default 'all';
update public.restaurant_staff set branch_scope=case when branch_id is null then 'all' else 'specific' end;
update public.restaurant_staff_invites set branch_scope=case when branch_id is null then 'all' else 'specific' end;
update public.restaurant_staff_signup_requests set branch_scope=case when branch_id is null then 'all' else 'specific' end;
alter table public.restaurant_staff add constraint restaurant_staff_branch_scope_check check(branch_scope in ('all','main','specific'));
alter table public.restaurant_staff_invites add constraint restaurant_staff_invites_branch_scope_check check(branch_scope in ('all','main','specific'));
alter table public.restaurant_staff_signup_requests add constraint restaurant_staff_signup_branch_scope_check check(branch_scope in ('all','main','specific'));
alter table public.restaurant_staff add constraint restaurant_staff_scope_branch_check check((branch_scope='specific' and branch_id is not null) or (branch_scope<>'specific' and branch_id is null));
alter table public.restaurant_staff_invites add constraint restaurant_staff_invites_scope_branch_check check((branch_scope='specific' and branch_id is not null) or (branch_scope<>'specific' and branch_id is null));
alter table public.restaurant_staff_signup_requests add constraint restaurant_staff_signup_scope_branch_check check((branch_scope='specific' and branch_id is not null) or (branch_scope<>'specific' and branch_id is null));
update public.restaurant_branches set is_main=false;
with first_branch as(select distinct on(restaurant_id) id from public.restaurant_branches where is_active order by restaurant_id,created_at,id)
update public.restaurant_branches b set is_main=true from first_branch f where b.id=f.id;
create unique index if not exists restaurant_branches_one_active_main_per_restaurant on public.restaurant_branches(restaurant_id) where is_main and is_active;

create or replace function private.restaurant_main_branch_id(p_restaurant_id uuid) returns uuid language sql stable security definer set search_path='pg_catalog','public' as $$ select id from public.restaurant_branches where restaurant_id=p_restaurant_id and is_active and is_main order by created_at,id limit 1 $$;
create or replace function private.staff_scope_matches_order(p_restaurant_id uuid,p_scope text,p_branch_id uuid,p_order_branch_id uuid) returns boolean language sql stable security definer set search_path='pg_catalog','public','private' as $$ select case when p_scope='all' then true when p_scope='main' then p_order_branch_id is not distinct from private.restaurant_main_branch_id(p_restaurant_id) when p_scope='specific' then p_branch_id is not null and p_order_branch_id is not distinct from p_branch_id else false end $$;

create or replace function private.staff_can_access_order(p_restaurant_id uuid,p_branch_id uuid,p_roles text[]) returns boolean language sql stable security definer set search_path='pg_catalog','public','private' as $$ select exists(select 1 from public.restaurant_staff s where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active and s.role=any(p_roles) and private.staff_scope_matches_order(s.restaurant_id,s.branch_scope,s.branch_id,p_branch_id) and private.staff_has_section_permission(p_restaurant_id,'t-orders')) $$;
create or replace function private.staff_can_manage_order(p_restaurant_id uuid,p_branch_id uuid,p_roles text[]) returns boolean language sql stable security definer set search_path='pg_catalog','public','private' as $$ select exists(select 1 from public.restaurant_staff s where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active and s.role=any(p_roles) and private.staff_scope_matches_order(s.restaurant_id,s.branch_scope,s.branch_id,p_branch_id) and private.staff_has_section_permission(p_restaurant_id,'t-orders')) $$;

drop function if exists public.get_restaurant_staff(uuid);
create function public.get_restaurant_staff(p_restaurant_id uuid) returns table(id uuid,email text,role text,branch_id uuid,branch_scope text,is_active boolean) language plpgsql stable security definer set search_path='pg_catalog','public','auth','private' as $$ begin if not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لعرض الموظفين'; end if; return query select s.id,u.email::text,s.role,s.branch_id,s.branch_scope,s.is_active from public.restaurant_staff s join auth.users u on u.id=s.user_id where s.restaurant_id=p_restaurant_id order by s.created_at; end $$;
drop function if exists public.get_restaurant_staff_signup_requests(uuid);
create function public.get_restaurant_staff_signup_requests(p_restaurant_id uuid) returns table(id uuid,full_name text,email text,created_at timestamptz,role text,branch_id uuid,branch_scope text,branch_name text) language plpgsql stable security definer set search_path='pg_catalog','public','private' as $$ begin if not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لعرض طلبات الموظفين'; end if; return query select q.id,coalesce(nullif(trim(u.raw_user_meta_data->>'full_name'),''),split_part(u.email,'@',1)),q.email,q.created_at,q.role,q.branch_id,q.branch_scope,b.name from public.restaurant_staff_signup_requests q join auth.users u on u.id=q.user_id left join public.restaurant_branches b on b.id=q.branch_id and b.restaurant_id=q.restaurant_id where q.restaurant_id=p_restaurant_id and q.status='pending' order by q.created_at asc; end $$;

create or replace function public.create_restaurant_staff_invite(p_restaurant_id uuid,p_role text,p_branch_scope text,p_branch_id uuid) returns text language plpgsql security definer set search_path='pg_catalog','public','private','auth','extensions' as $$
declare v_token text;v_limit integer;v_count integer;
begin
 if auth.uid() is null or not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'إنشاء دعوات الموظفين متاح لصاحب المطعم والإدارة العليا فقط'; end if;
 if p_role not in('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة'; end if;
 if p_branch_scope not in('all','main','specific') then raise exception 'نطاق الفروع غير صالح'; end if;
 if p_role='menu_editor' and p_branch_scope<>'all' then raise exception 'إدارة المنيو مشتركة على مستوى المطعم؛ اختر كل الفروع لهذا الدور'; end if;
 if (p_branch_scope='specific')<>(p_branch_id is not null) then raise exception 'حدد فرعاً واحداً فقط عند اختيار فرع محدد'; end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=p_restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح أو غير فعال'; end if;
 if p_branch_scope='main' and exists(select 1 from public.restaurant_branches where restaurant_id=p_restaurant_id and is_active) and private.restaurant_main_branch_id(p_restaurant_id) is null then raise exception 'عيّن الفرع الرئيسي أولاً'; end if;
 select max_staff into v_limit from private.restaurant_plan_resource_limits(p_restaurant_id);select count(*) into v_count from public.restaurant_staff where restaurant_id=p_restaurant_id and is_active;
 if v_limit is not null and v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit; end if;
 v_token:=encode(extensions.gen_random_bytes(32),'hex');
 insert into public.restaurant_staff_invites(restaurant_id,token_hash,role,branch_id,branch_scope,created_by,expires_at) values(p_restaurant_id,encode(extensions.digest(v_token,'sha256'),'hex'),p_role,p_branch_id,p_branch_scope,auth.uid(),now()+interval '48 hours');
 return v_token;
end $$;
create or replace function public.create_restaurant_staff_invite(p_restaurant_id uuid,p_role text,p_branch_id uuid default null) returns text language sql security definer set search_path='pg_catalog','public' as $$ select public.create_restaurant_staff_invite(p_restaurant_id,p_role,case when p_branch_id is null then 'all' else 'specific' end,p_branch_id) $$;

create or replace function public.update_restaurant_staff_invite_scope(p_token text,p_branch_scope text,p_branch_id uuid) returns void language plpgsql security definer set search_path='pg_catalog','public','private','extensions' as $$
declare v public.restaurant_staff_invites%rowtype;
begin
 if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً';end if;
 if p_token is null or length(p_token)<>64 or p_token !~ '^[0-9a-f]{64}$' then raise exception 'رمز الدعوة غير صالح';end if;
 if p_branch_scope not in('all','main','specific') or ((p_branch_scope='specific')<>(p_branch_id is not null)) then raise exception 'نطاق الفروع غير صالح';end if;
 select * into v from public.restaurant_staff_invites where token_hash=encode(extensions.digest(p_token,'sha256'),'hex') for update;
 if not found then raise exception 'الدعوة غير موجودة';end if;
 if not private.is_restaurant_owner_or_admin(v.restaurant_id) then raise exception 'غير مخول لتعديل الدعوة';end if;
 if v.used_at is not null or v.revoked_at is not null or v.expires_at<=now() then raise exception 'لا يمكن تعديل دعوة مستخدمة أو ملغاة أو منتهية';end if;
 if v.role='menu_editor' and p_branch_scope<>'all' then raise exception 'إدارة المنيو مشتركة على مستوى المطعم؛ اختر كل الفروع لهذا الدور';end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=v.restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح أو غير فعال';end if;
 if p_branch_scope='main' and exists(select 1 from public.restaurant_branches where restaurant_id=v.restaurant_id and is_active) and private.restaurant_main_branch_id(v.restaurant_id) is null then raise exception 'عيّن الفرع الرئيسي أولاً';end if;
 update public.restaurant_staff_invites set branch_scope=p_branch_scope,branch_id=p_branch_id where id=v.id and used_at is null and revoked_at is null and expires_at>now();
end $$;

create or replace function public.accept_restaurant_staff_invite(p_token text) returns text language plpgsql security definer set search_path='pg_catalog','public','private','auth','extensions' as $$
declare v_user_id uuid:=auth.uid();v_email text;v_invite public.restaurant_staff_invites%rowtype;v_owner_id uuid;v_slug text;v_status text;
begin
 if v_user_id is null then raise exception 'سجل الدخول أولاً لإرسال طلب الانضمام';end if;
 if p_token is null or length(p_token)<>64 or p_token !~ '^[0-9a-f]{64}$' then raise exception 'رابط الدعوة غير صالح';end if;
 select email into v_email from auth.users where id=v_user_id;if coalesce(trim(v_email),'')='' then raise exception 'تعذر قراءة البريد المرتبط بالحساب';end if;
 select * into v_invite from public.restaurant_staff_invites where token_hash=encode(extensions.digest(p_token,'sha256'),'hex') for update;if not found then raise exception 'الدعوة غير موجودة أو غير صالحة';end if;
 select owner_id,slug into v_owner_id,v_slug from public.restaurants where id=v_invite.restaurant_id;if not found then raise exception 'المطعم المرتبط بالدعوة لم يعد موجوداً';end if;
 if v_owner_id=v_user_id then raise exception 'حساب المالك لا يمكن إضافته كموظف';end if;
 if v_invite.used_at is not null then if v_invite.used_by=v_user_id and exists(select 1 from public.restaurant_staff_signup_requests where restaurant_id=v_invite.restaurant_id and user_id=v_user_id) then return v_slug;end if;raise exception 'تم استخدام رابط الدعوة مسبقاً';end if;
 if v_invite.revoked_at is not null then raise exception 'تم إلغاء هذه الدعوة';end if;if v_invite.expires_at<=now() then raise exception 'انتهت صلاحية الدعوة؛ اطلب رابطاً جديداً';end if;
 if exists(select 1 from public.restaurant_staff where restaurant_id=v_invite.restaurant_id and user_id=v_user_id and is_active) then raise exception 'هذا الحساب عضو فعال في المطعم مسبقاً';end if;
 if v_invite.branch_id is not null and not exists(select 1 from public.restaurant_branches where id=v_invite.branch_id and restaurant_id=v_invite.restaurant_id and is_active) then raise exception 'الفرع المرتبط بالدعوة لم يعد فعالاً';end if;
 if v_invite.branch_scope='main' and exists(select 1 from public.restaurant_branches where restaurant_id=v_invite.restaurant_id and is_active) and private.restaurant_main_branch_id(v_invite.restaurant_id) is null then raise exception 'الفرع الرئيسي غير محدد حالياً';end if;
 v_status:=public.submit_my_staff_signup_request(v_slug);
 update public.restaurant_staff_signup_requests set role=v_invite.role,branch_id=v_invite.branch_id,branch_scope=v_invite.branch_scope,updated_at=now() where restaurant_id=v_invite.restaurant_id and user_id=v_user_id;
 update public.restaurant_staff_invites set used_by=v_user_id,used_at=now() where id=v_invite.id and used_at is null and revoked_at is null;
 return v_slug;
end $$;

create or replace function public.review_restaurant_staff_signup_request(p_request_id uuid,p_decision text,p_role text,p_branch_scope text,p_branch_id uuid) returns void language plpgsql security definer set search_path='pg_catalog','public','private','auth' as $$
declare v_req public.restaurant_staff_signup_requests%rowtype;v_owner uuid;v_count integer;v_limit integer;
begin
 select * into v_req from public.restaurant_staff_signup_requests where id=p_request_id for update;if not found then raise exception 'طلب الموظف غير موجود';end if;
 select owner_id into v_owner from public.restaurants where id=v_req.restaurant_id;if v_owner is distinct from auth.uid() then raise exception 'قرار قبول أو رفض الموظف متاح لصاحب المطعم فقط';end if;
 if v_req.status<>'pending' then raise exception 'تمت مراجعة هذا الطلب مسبقاً';end if;
 if p_decision='reject' then update public.restaurant_staff_signup_requests set status='rejected',reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now() where id=p_request_id;return;end if;
 if p_decision<>'approve' then raise exception 'قرار المراجعة غير صالح';end if;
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
create or replace function public.review_restaurant_staff_signup_request(p_request_id uuid,p_decision text,p_role text default null,p_branch_id uuid default null) returns void language sql security definer set search_path='pg_catalog','public' as $$ select public.review_restaurant_staff_signup_request(p_request_id,p_decision,p_role,case when p_branch_id is null then 'all' else 'specific' end,p_branch_id) $$;

create or replace function public.update_restaurant_staff_access(p_staff_id uuid,p_role text,p_branch_scope text,p_branch_id uuid,p_permissions jsonb) returns void language plpgsql security definer set search_path='pg_catalog','public','private','auth' as $$
declare v_staff public.restaurant_staff%rowtype;v_owner uuid;v_allowed text[];v_valid constant text[]:=array['t-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches','t-delivery','t-coupons','t-loyalty','t-offers','t-panel-theme','t-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items','t-seasonal']::text[];
begin
 select * into v_staff from public.restaurant_staff where id=p_staff_id for update;if not found then raise exception 'الموظف غير موجود';end if;
 select owner_id into v_owner from public.restaurants where id=v_staff.restaurant_id;if v_owner is distinct from(select auth.uid()) and not public.is_super_admin() then raise exception 'غير مخول لتعديل صلاحيات الموظف';end if;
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
create or replace function public.update_restaurant_staff_access(p_staff_id uuid,p_role text,p_branch_id uuid default null,p_permissions jsonb default null) returns void language sql security definer set search_path='pg_catalog','public' as $$ select public.update_restaurant_staff_access(p_staff_id,p_role,case when p_branch_id is null then 'all' else 'specific' end,p_branch_id,p_permissions) $$;

create or replace function public.set_restaurant_main_branch(p_restaurant_id uuid,p_branch_id uuid) returns void language plpgsql security definer set search_path='pg_catalog','public','private' as $$ begin
 if auth.uid() is null or not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لتغيير الفرع الرئيسي';end if;
 if p_branch_id is null then if exists(select 1 from public.restaurant_branches where restaurant_id=p_restaurant_id and is_active) then raise exception 'اختر فرعاً نشطاً ليكون الفرع الرئيسي';end if;update public.restaurant_branches set is_main=false where restaurant_id=p_restaurant_id;return;end if;
 if not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=p_restaurant_id and is_active) then raise exception 'الفرع الرئيسي يجب أن يكون فرعاً نشطاً تابعاً للمطعم';end if;
 update public.restaurant_branches set is_main=false where restaurant_id=p_restaurant_id and is_main;update public.restaurant_branches set is_main=true where id=p_branch_id and restaurant_id=p_restaurant_id;
end $$;

create or replace function private.set_first_branch_as_main() returns trigger language plpgsql security definer set search_path='pg_catalog','public' as $$ begin if new.is_active and not exists(select 1 from public.restaurant_branches where restaurant_id=new.restaurant_id and is_active and is_main) then new.is_main:=true;end if;return new;end $$;
drop trigger if exists restaurant_branches_first_main on public.restaurant_branches;
create trigger restaurant_branches_first_main before insert on public.restaurant_branches for each row execute function private.set_first_branch_as_main();
create or replace function private.keep_main_branch_when_deactivated() returns trigger language plpgsql security definer set search_path='pg_catalog','public' as $$ declare v_next uuid;begin if old.is_main and old.is_active and not new.is_active then select id into v_next from public.restaurant_branches where restaurant_id=new.restaurant_id and id<>new.id and is_active order by created_at,id limit 1;if v_next is not null then update public.restaurant_branches set is_main=true where id=v_next;end if;new.is_main:=false;end if;return new;end $$;
drop trigger if exists restaurant_branches_keep_main on public.restaurant_branches;
create trigger restaurant_branches_keep_main before update of is_active on public.restaurant_branches for each row execute function private.keep_main_branch_when_deactivated();

create or replace function public.get_staff_restaurant_report_orders(p_restaurant_id uuid,p_from timestamptz,p_to timestamptz,p_limit integer default 2000) returns table(order_code text,total numeric,status text,items jsonb,created_at timestamptz,branch_id uuid,branch_name text) language plpgsql stable security definer set search_path='pg_catalog','public','private' as $$
declare v_scope text;v_branch_id uuid;
begin
 if auth.uid() is null or not private.staff_has_section_permission(p_restaurant_id,'t-reports') then raise exception 'لا تملك صلاحية عرض تقارير المطعم';end if;
 select s.branch_scope,s.branch_id into v_scope,v_branch_id from public.restaurant_staff s where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active limit 1;
 return query select o.order_code::text,o.total,o.status,o.items,o.created_at,o.branch_id,b.name::text from public.restaurant_orders o left join public.restaurant_branches b on b.id=o.branch_id and b.restaurant_id=o.restaurant_id where o.restaurant_id=p_restaurant_id and o.created_at>=p_from and o.created_at<=p_to and private.staff_scope_matches_order(p_restaurant_id,v_scope,v_branch_id,o.branch_id) order by o.created_at desc limit greatest(1,least(coalesce(p_limit,2000),2000));
end $$;
notify pgrst,'reload schema';