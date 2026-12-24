-- Granular restaurant staff section permissions. Staged for review only;
-- do not apply to the live Supabase project until explicitly approved.

-- Reuse the established permission table so existing staff grants are preserved.
create table if not exists public.restaurant_staff_permissions (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  staff_id uuid primary key references public.restaurant_staff(id) on delete cascade,
  allowed_sections text[] not null default '{}'::text[],
  updated_by uuid references auth.users(id) on delete set null,
  updated_at timestamptz not null default now()
);
alter table public.restaurant_staff_permissions
  drop constraint if exists restaurant_staff_permissions_allowed_sections_check;
alter table public.restaurant_staff_permissions
  add constraint restaurant_staff_permissions_allowed_sections_check
  check (allowed_sections <@ array[
    't-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches',
    't-delivery','t-coupons','t-loyalty','t-offers','t-panel-theme',
    't-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items'
  ]::text[]);
alter table public.restaurant_staff_permissions enable row level security;
drop policy if exists restaurant_staff_permissions_owner_all on public.restaurant_staff_permissions;
drop policy if exists restaurant_staff_permissions_owner_select on public.restaurant_staff_permissions;
create policy restaurant_staff_permissions_owner_select on public.restaurant_staff_permissions for select to authenticated
using(private.is_restaurant_owner_or_admin(restaurant_id));
drop policy if exists restaurant_staff_permissions_owner_insert on public.restaurant_staff_permissions;
create policy restaurant_staff_permissions_owner_insert on public.restaurant_staff_permissions for insert to authenticated
with check(private.is_restaurant_owner_or_admin(restaurant_id));
drop policy if exists restaurant_staff_permissions_owner_update on public.restaurant_staff_permissions;
create policy restaurant_staff_permissions_owner_update on public.restaurant_staff_permissions for update to authenticated
using(private.is_restaurant_owner_or_admin(restaurant_id))
with check(private.is_restaurant_owner_or_admin(restaurant_id));
drop policy if exists restaurant_staff_permissions_owner_delete on public.restaurant_staff_permissions;
drop policy if exists restaurant_staff_permissions_staff_read_own on public.restaurant_staff_permissions;

create or replace function private.staff_default_sections(p_role text)
returns text[] language sql immutable set search_path=pg_catalog
as $$ select case p_role
 when 'manager' then array[
  't-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches','t-delivery','t-coupons',
  't-loyalty','t-offers','t-panel-theme','t-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items'
 ]::text[]
 when 'order_manager' then array['t-orders']::text[]
 when 'menu_editor' then array['t-info','t-media','t-colors','t-tpl','t-cats','t-items']::text[]
 else array[]::text[] end; $$;
revoke all on function private.staff_default_sections(text) from public,anon,authenticated;

create or replace function private.staff_default_permissions(p_role text)
returns jsonb language sql immutable set search_path=pg_catalog
as $$ select to_jsonb(private.staff_default_sections(p_role)); $$;
revoke all on function private.staff_default_permissions(text) from public,anon,authenticated;

create or replace function private.restaurant_subscription_is_active(p_restaurant_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public
as $$ select exists(
 select 1 from public.subscriptions s
 where s.restaurant_id=p_restaurant_id and s.status='active'
 and (
  (coalesce(s.plan_type,'trial')='trial' and coalesce(s.trial_ends_at,s.expires_at,'-infinity'::timestamptz)>now())
  or (coalesce(s.plan_type,'trial')<>'trial' and s.payment_status='paid' and coalesce(s.expires_at,'-infinity'::timestamptz)>now())
 )
); $$;
revoke all on function private.restaurant_subscription_is_active(uuid) from public,anon,authenticated;

create or replace function private.staff_has_any_tab_permission(p_restaurant_id uuid,p_tabs text[])
returns boolean language sql stable security definer set search_path=pg_catalog,public,private
as $$ select exists(
 select 1 from public.restaurant_staff s
 left join public.restaurant_staff_permissions sp on sp.staff_id=s.id and sp.restaurant_id=s.restaurant_id
 left join public.subscriptions sub on sub.restaurant_id=s.restaurant_id
 cross join lateral unnest(coalesce(sp.allowed_sections,private.staff_default_sections(s.role))) granted(tab)
 where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active
 and private.restaurant_subscription_is_active(s.restaurant_id)
 and granted.tab=any(coalesce(p_tabs,array[]::text[]))
 and (s.branch_id is null or granted.tab=any(array['t-orders','t-kitchen','t-reports']::text[]))
 and (coalesce(sub.plan_type,'trial')<>'basic' or granted.tab<>all(array['t-kitchen','t-reports','t-offers','t-coupons']::text[]))
); $$;
revoke all on function private.staff_has_any_tab_permission(uuid,text[]) from public,anon,authenticated;
grant execute on function private.staff_has_any_tab_permission(uuid,text[]) to authenticated;

create or replace function private.staff_has_global_tab_permission(p_restaurant_id uuid,p_tab text)
returns boolean language sql stable security definer set search_path=pg_catalog,public,private
as $$ select exists(
 select 1 from public.restaurant_staff s
 left join public.restaurant_staff_permissions sp on sp.staff_id=s.id and sp.restaurant_id=s.restaurant_id
 left join public.subscriptions sub on sub.restaurant_id=s.restaurant_id
 where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active and s.branch_id is null
 and private.restaurant_subscription_is_active(s.restaurant_id)
 and p_tab=any(coalesce(sp.allowed_sections,private.staff_default_sections(s.role)))
 and (coalesce(sub.plan_type,'trial')<>'basic' or p_tab<>all(array['t-kitchen','t-reports','t-offers','t-coupons']::text[]))
); $$;
revoke all on function private.staff_has_global_tab_permission(uuid,text) from public,anon,authenticated;
grant execute on function private.staff_has_global_tab_permission(uuid,text) to authenticated;

create or replace function private.staff_can_access_order(p_restaurant_id uuid,p_branch_id uuid,p_roles text[])
returns boolean language sql stable security definer set search_path=pg_catalog,public,private
as $$ select exists(
 select 1 from public.restaurant_staff s
 left join public.restaurant_staff_permissions sp on sp.staff_id=s.id and sp.restaurant_id=s.restaurant_id
 where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active and s.role=any(p_roles)
 and private.restaurant_subscription_is_active(s.restaurant_id)
 and 't-orders'=any(coalesce(sp.allowed_sections,private.staff_default_sections(s.role)))
 and (s.branch_id is null or s.branch_id is not distinct from p_branch_id)
); $$;
revoke all on function private.staff_can_access_order(uuid,uuid,text[]) from public,anon,authenticated;
grant execute on function private.staff_can_access_order(uuid,uuid,text[]) to authenticated;

-- Extend the owner-only staff list RPC with each member's saved permissions.
drop function if exists public.get_restaurant_staff(uuid);
create function public.get_restaurant_staff(p_restaurant_id uuid)
returns table(id uuid,email text,role text,branch_id uuid,is_active boolean,permissions jsonb)
language plpgsql stable security definer set search_path=pg_catalog,public,auth,private
as $$ begin
 if not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لعرض الموظفين'; end if;
 return query select s.id,u.email::text,s.role,s.branch_id,s.is_active,
 to_jsonb(coalesce(sp.allowed_sections,private.staff_default_sections(s.role)))
 from public.restaurant_staff s join auth.users u on u.id=s.user_id
 left join public.restaurant_staff_permissions sp on sp.staff_id=s.id and sp.restaurant_id=s.restaurant_id
 where s.restaurant_id=p_restaurant_id order by s.created_at;
end; $$;
revoke all on function public.get_restaurant_staff(uuid) from public,anon;
grant execute on function public.get_restaurant_staff(uuid) to authenticated;

create or replace function public.get_restaurant_staff_permissions(p_restaurant_id uuid)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,public,private
as $$ declare v_permissions jsonb; begin
 select to_jsonb(case when s.branch_id is null
   then coalesce(sp.allowed_sections,private.staff_default_sections(s.role))
   else array(select x from unnest(coalesce(sp.allowed_sections,private.staff_default_sections(s.role))) x
     where x=any(array['t-orders','t-kitchen','t-reports']::text[]))
 end) into v_permissions
 from public.restaurant_staff s
 left join public.restaurant_staff_permissions sp on sp.staff_id=s.id and sp.restaurant_id=s.restaurant_id
 where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active;
 if not found then raise exception 'لا توجد عضوية موظف فعالة لهذا المطعم'; end if;
 return coalesce(v_permissions,'[]'::jsonb);
end; $$;
revoke all on function public.get_restaurant_staff_permissions(uuid) from public,anon;
grant execute on function public.get_restaurant_staff_permissions(uuid) to authenticated;

create or replace function public.update_restaurant_staff_access(
 p_staff_id uuid,p_role text,p_branch_id uuid default null,p_permissions jsonb default null
) returns void language plpgsql security definer set search_path=pg_catalog,public,private,auth
as $$ declare v_staff public.restaurant_staff%rowtype; v_owner uuid; v_allowed text[];
begin
 select * into v_staff from public.restaurant_staff where id=p_staff_id for update;
 if not found then raise exception 'الموظف غير موجود'; end if;
 select owner_id into v_owner from public.restaurants where id=v_staff.restaurant_id;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then raise exception 'غير مخول لتعديل صلاحيات الموظف'; end if;
 if p_role is null or p_role not in ('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة'; end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=v_staff.restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح'; end if;
  if p_role='menu_editor' and p_branch_id is not null then raise exception 'إدارة المنيو مشتركة على مستوى المطعم؛ اختر كل الفروع لهذا الدور'; end if;
 if p_role='manager' then
   if p_permissions is null or jsonb_typeof(p_permissions)<>'array' or jsonb_array_length(p_permissions)=0 then raise exception 'حدد قسماً واحداً على الأقل'; end if;
   v_allowed:=array['t-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches','t-delivery','t-coupons','t-loyalty','t-offers','t-panel-theme','t-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items'];
   select coalesce(array_agg(distinct p.tab order by p.tab),array[]::text[]) into v_allowed
   from jsonb_array_elements_text(p_permissions) as p(tab);
   if coalesce(cardinality(v_allowed),0)=0 then raise exception 'حدد قسماً صحيحاً واحداً على الأقل'; end if;
   if exists(select 1 from unnest(v_allowed) tab where not (tab=any(array[
     't-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches','t-delivery','t-coupons',
     't-loyalty','t-offers','t-panel-theme','t-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items'
   ]::text[]))) then raise exception 'توجد صلاحية قسم غير معتمدة'; end if;
   if 't-kitchen'=any(v_allowed) and not 't-orders'=any(v_allowed) then raise exception 'صلاحية المطبخ تتطلب صلاحية الطلبات'; end if;
 else
   select private.staff_default_sections(p_role) into v_allowed;
 end if;
 update public.restaurant_staff set role=p_role,branch_id=p_branch_id,updated_at=now()
 where id=p_staff_id and restaurant_id=v_staff.restaurant_id;
 insert into public.restaurant_staff_permissions(restaurant_id,staff_id,allowed_sections,updated_by,updated_at)
 values(v_staff.restaurant_id,p_staff_id,v_allowed,(select auth.uid()),now())
 on conflict(staff_id) do update set restaurant_id=excluded.restaurant_id,allowed_sections=excluded.allowed_sections,
 updated_by=excluded.updated_by,updated_at=now();
end; $$;
revoke all on function public.update_restaurant_staff_access(uuid,text,uuid,jsonb) from public,anon;
grant execute on function public.update_restaurant_staff_access(uuid,text,uuid,jsonb) to authenticated;

-- Orders require the explicit orders section grant and preserve branch isolation.
drop policy if exists restaurant_orders_owner_select on public.restaurant_orders;
create policy restaurant_orders_owner_select on public.restaurant_orders for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_owner_update on public.restaurant_orders;
create policy restaurant_orders_owner_update on public.restaurant_orders for update to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_owner_delete on public.restaurant_orders;
create policy restaurant_orders_owner_delete on public.restaurant_orders for delete to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));

-- Align the storage quota trigger with explicit media permission while preserving subscription enforcement.
create or replace function private.enforce_menu_media_plan_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,storage,private
as $$
declare
 v_slug text; v_owner uuid; v_restaurant_id uuid; v_max_images integer; v_count integer;
 v_sub_status text; v_payment_status text; v_expires timestamptz; v_trial_ends timestamptz; v_plan text;
begin
 if new.bucket_id<>'menu-media' then return new; end if;
 if (storage.foldername(new.name))[1]<>'restaurants' or coalesce((storage.foldername(new.name))[2],'')='' then raise exception 'مسار الصورة غير صالح'; end if;
 v_slug:=(storage.foldername(new.name))[2];
 select r.id,r.owner_id,s.status,s.payment_status,s.expires_at,s.trial_ends_at,s.plan_type
 into v_restaurant_id,v_owner,v_sub_status,v_payment_status,v_expires,v_trial_ends,v_plan
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id where r.slug=v_slug;
 if v_restaurant_id is null then raise exception 'المطعم غير موجود'; end if;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin()
    and not private.staff_has_any_tab_permission(v_restaurant_id,array['t-media']) then
   raise exception 'غير مخول لرفع الصور';
 end if;
 if v_sub_status is distinct from 'active'
 or (coalesce(v_plan,'trial')='trial' and coalesce(v_trial_ends,v_expires,'-infinity'::timestamptz)<=now())
 or (coalesce(v_plan,'trial')<>'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires,'-infinity'::timestamptz)<=now())) then
   raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';
 end if;
 select max_images into v_max_images from private.plan_limits_for_restaurant(v_restaurant_id);
 if tg_op='UPDATE' then
   select count(*)::integer into v_count from storage.objects o where o.bucket_id='menu-media' and (storage.foldername(o.name))[2]=v_slug and o.id<>old.id and o.archived_at is null and not o.is_delete_marker;
 else
   select count(*)::integer into v_count from storage.objects o where o.bucket_id='menu-media' and (storage.foldername(o.name))[2]=v_slug and o.archived_at is null and not o.is_delete_marker;
 end if;
 if v_count>=v_max_images then raise exception 'وصلت حد الصور في باقتك: الحد % صورة',v_max_images; end if;
 return new;
end; $$;
revoke all on function private.enforce_menu_media_plan_limits() from public,anon,authenticated;

-- Creating or deleting the restaurant's shared menu record remains owner/admin-only.
drop policy if exists restaurant_menus_owner_insert on public.restaurant_menus;
create policy restaurant_menus_owner_insert on public.restaurant_menus for insert to authenticated
with check(private.is_restaurant_owner_or_admin(restaurant_id));

-- Menu reads/updates require an allowed menu section; image uploads require media permission.
drop policy if exists restaurant_menus_owner_select on public.restaurant_menus;
create policy restaurant_menus_owner_select on public.restaurant_menus for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_has_any_tab_permission(restaurant_id,array['t-info','t-media','t-colors','t-tpl','t-cats','t-items']));
drop policy if exists restaurant_menus_owner_update on public.restaurant_menus;
create policy restaurant_menus_owner_update on public.restaurant_menus for update to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_has_any_tab_permission(restaurant_id,array['t-info','t-media','t-colors','t-tpl','t-cats','t-items']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_has_any_tab_permission(restaurant_id,array['t-info','t-media','t-colors','t-tpl','t-cats','t-items']));

drop policy if exists menu_media_owner_upload on storage.objects;
create policy menu_media_owner_upload on storage.objects for insert to authenticated
with check(bucket_id='menu-media' and (public.is_super_admin()
 or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid()))
 or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and private.staff_has_any_tab_permission(r.id,array['t-media']))));
drop policy if exists menu_media_owner_update on storage.objects;
create policy menu_media_owner_update on storage.objects for update to authenticated
using(bucket_id='menu-media' and (public.is_super_admin()
 or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid()))
 or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and private.staff_has_any_tab_permission(r.id,array['t-media']))))
with check(bucket_id='menu-media' and (public.is_super_admin()
 or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid()))
 or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and private.staff_has_any_tab_permission(r.id,array['t-media']))));

-- Deleting menu media requires the same explicit media permission.
drop policy if exists menu_media_owner_delete on storage.objects;
create policy menu_media_owner_delete on storage.objects for delete to authenticated
using(bucket_id='menu-media' and (public.is_super_admin()
 or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid()))
 or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and private.staff_has_any_tab_permission(r.id,array['t-media']))));


-- Preserve subscription and plan-limit enforcement while authorizing the selected resource sections.
create or replace function private.enforce_restaurant_resource_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private
as $$
declare
 v_owner uuid; v_limit integer; v_count integer; v_plan text;
 v_sub_status text; v_payment_status text; v_expires timestamptz; v_trial_ends timestamptz;
begin
 select r.owner_id,s.plan_type,s.status,s.payment_status,s.expires_at,s.trial_ends_at
 into v_owner,v_plan,v_sub_status,v_payment_status,v_expires,v_trial_ends
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id
 where r.id=new.restaurant_id;
 if v_owner is null then raise exception 'المطعم غير موجود'; end if;

 if tg_table_name='restaurant_branches' then
   if v_owner is distinct from (select auth.uid()) and not public.is_super_admin()
      and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-branches'])
      and not ((select auth.uid()) is null and new.slug='main' and tg_op='INSERT') then
     raise exception 'غير مخول لإدارة الفروع';
   end if;
 elsif tg_table_name='restaurant_staff' then
   if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then
     raise exception 'غير مخول لإدارة الموظفين';
   end if;
 elsif tg_table_name='restaurant_offers' then
   if v_owner is distinct from (select auth.uid()) and not public.is_super_admin()
      and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-offers']) then
     raise exception 'غير مخول لإدارة العروض';
   end if;
 end if;

 if not public.is_super_admin() and (
   v_sub_status is distinct from 'active'
   or (coalesce(v_plan,'trial')='trial' and coalesce(v_trial_ends,v_expires,'-infinity'::timestamptz)<=now())
   or (coalesce(v_plan,'trial')<>'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires,'-infinity'::timestamptz)<=now()))
 ) then
   raise exception 'انتهت التجربة أو الاشتراك — اختر باقة وأكمل الدفع لتفعيل المميزات';
 end if;

 if tg_table_name='restaurant_branches' then
   if new.is_active then
     select max_branches into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
     select count(*)::integer into v_count from public.restaurant_branches b
     where b.restaurant_id=new.restaurant_id and b.is_active and (tg_op<>'UPDATE' or b.id<>new.id);
     if v_limit is not null and v_count>=v_limit then raise exception 'وصلت حد الفروع في باقتك: الحد %',v_limit; end if;
   end if;
 elsif tg_table_name='restaurant_staff' then
   if new.is_active then
     select max_staff into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
     select count(*)::integer into v_count from public.restaurant_staff s
     where s.restaurant_id=new.restaurant_id and s.is_active and (tg_op<>'UPDATE' or s.id<>new.id);
     if v_limit is not null and v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit; end if;
   end if;
 elsif tg_table_name='restaurant_offers' then
   select plan_type,max_active_offers into v_plan,v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
   if new.is_active then
     if v_limit=0 then raise exception 'العروض متاحة ابتداءً من باقة Pro'; end if;
     if v_plan='pro' and new.applies_to<>'all' then raise exception 'العروض المخصصة للأقسام أو الأصناف متاحة في Premium فقط'; end if;
     if v_limit is not null then
       select count(*)::integer into v_count from public.restaurant_offers o
       where o.restaurant_id=new.restaurant_id and o.is_active and (tg_op<>'UPDATE' or o.id<>new.id);
       if v_count>=v_limit then raise exception 'وصلت الحد الأقصى للعروض النشطة: %',v_limit; end if;
     end if;
   end if;
 end if;
 new.updated_at=now();
 return new;
end; $$;

revoke all on function private.enforce_restaurant_resource_limits() from public,anon,authenticated;

-- Subscription and billing records remain strictly owner/admin-only for every staff role.
drop policy if exists subscriptions_owner_select on public.subscriptions;
create policy subscriptions_owner_select on public.subscriptions for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin());

-- Replace owner-only policies with per-section grants for operational resources.
drop policy if exists restaurant_branches_owner_manage on public.restaurant_branches;
create policy restaurant_branches_owner_manage on public.restaurant_branches for all to authenticated
using(private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_any_tab_permission(restaurant_id,array['t-branches']))
with check(private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_any_tab_permission(restaurant_id,array['t-branches']));
drop policy if exists restaurant_offers_owner_manage on public.restaurant_offers;
create policy restaurant_offers_owner_manage on public.restaurant_offers for all to authenticated
using(private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_any_tab_permission(restaurant_id,array['t-offers']))
with check(private.is_restaurant_owner_or_admin(restaurant_id) or private.staff_has_any_tab_permission(restaurant_id,array['t-offers']));
drop policy if exists restaurant_delivery_zones_owner_manage on public.restaurant_delivery_zones;
create policy restaurant_delivery_zones_owner_manage on public.restaurant_delivery_zones for all to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-delivery']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-delivery']));
drop policy if exists restaurant_coupons_owner_manage on public.restaurant_coupons;
create policy restaurant_coupons_owner_manage on public.restaurant_coupons for all to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-coupons']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-coupons']));
drop policy if exists restaurant_loyalty_settings_owner_manage on public.restaurant_loyalty_settings;
create policy restaurant_loyalty_settings_owner_manage on public.restaurant_loyalty_settings for all to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-loyalty']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-loyalty']));
drop policy if exists restaurant_loyalty_accounts_owner_read on public.restaurant_loyalty_accounts;
create policy restaurant_loyalty_accounts_owner_read on public.restaurant_loyalty_accounts for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-loyalty']));
drop policy if exists restaurant_loyalty_ledger_owner_read on public.restaurant_loyalty_ledger;
create policy restaurant_loyalty_ledger_owner_read on public.restaurant_loyalty_ledger for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-loyalty']));
drop policy if exists restaurant_reviews_owner_manage on public.restaurant_reviews;
create policy restaurant_reviews_owner_manage on public.restaurant_reviews for all to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-reviews']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-reviews']));
drop policy if exists site_issues_owner_manage on public.site_issues;
create policy site_issues_owner_manage on public.site_issues for all to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-issues']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() or private.staff_has_any_tab_permission(restaurant_id,array['t-issues']));
drop policy if exists restaurant_stats_owner_select on public.restaurant_stats;
create policy restaurant_stats_owner_select on public.restaurant_stats for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_has_global_tab_permission(restaurant_id,'t-reports'));

-- Reports can read only the assigned branch orders; order editing still requires t-orders.
create or replace function private.staff_can_read_report_orders(p_restaurant_id uuid,p_branch_id uuid)
returns boolean language sql stable security definer set search_path=pg_catalog,public,private
as $$ select exists(
 select 1 from public.restaurant_staff s
 left join public.restaurant_staff_permissions sp on sp.staff_id=s.id and sp.restaurant_id=s.restaurant_id
 left join public.subscriptions sub on sub.restaurant_id=s.restaurant_id
 where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active
 and private.restaurant_subscription_is_active(s.restaurant_id)
 and 't-reports'=any(coalesce(sp.allowed_sections,private.staff_default_sections(s.role)))
 and coalesce(sub.plan_type,'trial')<>'basic'
 and (s.branch_id is null or s.branch_id is not distinct from p_branch_id)
); $$;
revoke all on function private.staff_can_read_report_orders(uuid,uuid) from public,anon,authenticated;
grant execute on function private.staff_can_read_report_orders(uuid,uuid) to authenticated;
drop policy if exists restaurant_orders_owner_select on public.restaurant_orders;
create policy restaurant_orders_owner_select on public.restaurant_orders for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']) or private.staff_can_read_report_orders(restaurant_id,branch_id));

-- Branch names may be read by a report-only manager for the report breakdown, without branch-management rights.
drop policy if exists restaurant_branches_report_select on public.restaurant_branches;
create policy restaurant_branches_report_select on public.restaurant_branches for select to authenticated
using(private.staff_can_read_report_orders(restaurant_id,id));

-- Allow a manager to read menu data for offer targeting without granting menu write access.
drop policy if exists restaurant_menus_owner_select on public.restaurant_menus;
create policy restaurant_menus_owner_select on public.restaurant_menus for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin()
 or private.staff_has_any_tab_permission(restaurant_id,array['t-info','t-media','t-colors','t-tpl','t-cats','t-items','t-offers']));

-- Enforce which portions of the shared menu document a staff member may actually modify.
create or replace function private.enforce_staff_menu_section_permissions()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private
as $$
begin
 if exists(select 1 from public.restaurants r where r.id=new.restaurant_id and r.owner_id=(select auth.uid())) or public.is_super_admin() then return new; end if;
 if new.data->'items' is distinct from old.data->'items' and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-items']) then raise exception 'غير مخول لتعديل الأصناف'; end if;
 if new.data->'categories' is distinct from old.data->'categories' and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-cats']) then raise exception 'غير مخول لتعديل الأقسام'; end if;
 if (new.data - array['restaurant','categories','items']::text[]) is distinct from (old.data - array['restaurant','categories','items']::text[]) then
   raise exception 'غير مخول لتعديل بيانات منيو غير مصنفة';
 end if;
 if exists(
   select 1
   from jsonb_each(coalesce(new.data->'restaurant','{}'::jsonb)) n
   full join jsonb_each(coalesce(old.data->'restaurant','{}'::jsonb)) o using(key)
   where n.value is distinct from o.value
     and coalesce(n.key,o.key)<>all(array[
       'name','subtitle','phone','whatsapp','mapUrl','currency','hours','deliveryFee','waFooter','orderingEnabled',
       'instagram','tiktok','facebook','heroImage','logoImage','paletteId','accent','customerThemeConfig',
       'siteTheme','seasonalTheme','seasonal_theme','seasonalMusicName','seasonalYear','seasonalSoundEnabled',
       'seasonalSoundVolume','seasonalFxIntensity','seasonalMusicTracks','autoHotEnabled','autoHotCategoryId','catTemplate'
     ]::text[])
 ) then raise exception 'غير مخول لتعديل إعدادات مطعم غير مصنفة'; end if;

 -- Restaurant profile fields are separated by their actual dashboard section.
 if (new.data->'restaurant'->'name' is distinct from old.data->'restaurant'->'name'
  or new.data->'restaurant'->'subtitle' is distinct from old.data->'restaurant'->'subtitle'
  or new.data->'restaurant'->'phone' is distinct from old.data->'restaurant'->'phone'
  or new.data->'restaurant'->'whatsapp' is distinct from old.data->'restaurant'->'whatsapp'
  or new.data->'restaurant'->'mapUrl' is distinct from old.data->'restaurant'->'mapUrl'
  or new.data->'restaurant'->'currency' is distinct from old.data->'restaurant'->'currency'
  or new.data->'restaurant'->'hours' is distinct from old.data->'restaurant'->'hours'
  or new.data->'restaurant'->'deliveryFee' is distinct from old.data->'restaurant'->'deliveryFee'
  or new.data->'restaurant'->'waFooter' is distinct from old.data->'restaurant'->'waFooter'
  or new.data->'restaurant'->'orderingEnabled' is distinct from old.data->'restaurant'->'orderingEnabled'
  or new.data->'restaurant'->'instagram' is distinct from old.data->'restaurant'->'instagram'
  or new.data->'restaurant'->'tiktok' is distinct from old.data->'restaurant'->'tiktok'
  or new.data->'restaurant'->'facebook' is distinct from old.data->'restaurant'->'facebook')
  and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-info']) then
   raise exception 'غير مخول لتعديل بيانات المطعم والتواصل';
 end if;
 if (new.data->'restaurant'->'heroImage' is distinct from old.data->'restaurant'->'heroImage'
  or new.data->'restaurant'->'logoImage' is distinct from old.data->'restaurant'->'logoImage')
  and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-media']) then
   raise exception 'غير مخول لتعديل صور المطعم';
 end if;
 if (new.data->'restaurant'->'paletteId' is distinct from old.data->'restaurant'->'paletteId'
  or new.data->'restaurant'->'accent' is distinct from old.data->'restaurant'->'accent'
  or new.data->'restaurant'->'customerThemeConfig' is distinct from old.data->'restaurant'->'customerThemeConfig')
  and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-colors']) then
   raise exception 'غير مخول لتعديل ألوان المطعم';
 end if;
 if (new.data->'restaurant'->'siteTheme' is distinct from old.data->'restaurant'->'siteTheme'
  or new.data->'restaurant'->'seasonalTheme' is distinct from old.data->'restaurant'->'seasonalTheme'
  or new.data->'restaurant'->'seasonal_theme' is distinct from old.data->'restaurant'->'seasonal_theme'
  or new.data->'restaurant'->'seasonalMusicName' is distinct from old.data->'restaurant'->'seasonalMusicName'
  or new.data->'restaurant'->'seasonalYear' is distinct from old.data->'restaurant'->'seasonalYear'
  or new.data->'restaurant'->'seasonalSoundEnabled' is distinct from old.data->'restaurant'->'seasonalSoundEnabled'
  or new.data->'restaurant'->'seasonalSoundVolume' is distinct from old.data->'restaurant'->'seasonalSoundVolume'
  or new.data->'restaurant'->'seasonalFxIntensity' is distinct from old.data->'restaurant'->'seasonalFxIntensity'
  or new.data->'restaurant'->'seasonalMusicTracks' is distinct from old.data->'restaurant'->'seasonalMusicTracks'
  or new.data->'restaurant'->'autoHotEnabled' is distinct from old.data->'restaurant'->'autoHotEnabled'
  or new.data->'restaurant'->'autoHotCategoryId' is distinct from old.data->'restaurant'->'autoHotCategoryId')
  and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-site-theme']) then
   raise exception 'غير مخول لتعديل ثيم الموقع والمؤثرات';
 end if;
 if new.data->'restaurant'->'catTemplate' is distinct from old.data->'restaurant'->'catTemplate'
  and not private.staff_has_any_tab_permission(new.restaurant_id,array['t-tpl']) then
   raise exception 'غير مخول لتعديل قوالب الأقسام';
 end if;
 return new;
end; $$;
revoke all on function private.enforce_staff_menu_section_permissions() from public,anon,authenticated;
drop trigger if exists restaurant_menus_staff_section_permissions on public.restaurant_menus;
create trigger restaurant_menus_staff_section_permissions before update of data on public.restaurant_menus
for each row execute function private.enforce_staff_menu_section_permissions();
