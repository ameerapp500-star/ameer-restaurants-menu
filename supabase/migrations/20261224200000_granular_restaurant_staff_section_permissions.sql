-- Granular restaurant staff section permissions. Staged for review only;
-- do not apply to the live Supabase project until explicitly approved.

alter table public.restaurant_staff add column if not exists permissions jsonb;
do $$ begin
  if not exists(select 1 from pg_constraint where conname='restaurant_staff_permissions_array_check') then
    alter table public.restaurant_staff add constraint restaurant_staff_permissions_array_check
      check (permissions is null or jsonb_typeof(permissions)='array');
  end if;
end $$;

create or replace function private.staff_default_permissions(p_role text)
returns jsonb language sql immutable set search_path=pg_catalog
as $$ select case p_role
  when 'manager' then '["t-orders","t-kitchen","t-issues","t-reviews","t-reports","t-branches","t-delivery","t-coupons","t-loyalty","t-offers","t-panel-theme","t-site-theme","t-info","t-media","t-colors","t-tpl","t-cats","t-items"]'::jsonb
  when 'order_manager' then '["t-orders"]'::jsonb
  when 'menu_editor' then '["t-info","t-media","t-colors","t-tpl","t-cats","t-items"]'::jsonb
  else '[]'::jsonb end; $$;
revoke all on function private.staff_default_permissions(text) from public,anon,authenticated;

create or replace function private.staff_has_any_tab_permission(p_restaurant_id uuid,p_tabs text[])
returns boolean language sql stable security definer set search_path=pg_catalog,public,private
as $$ select exists(select 1 from public.restaurant_staff s where s.restaurant_id=p_restaurant_id
 and s.user_id=(select auth.uid()) and s.is_active
 and coalesce(s.permissions,private.staff_default_permissions(s.role)) ?| p_tabs); $$;
revoke all on function private.staff_has_any_tab_permission(uuid,text[]) from public,anon,authenticated;

create or replace function private.staff_can_access_order(p_restaurant_id uuid,p_branch_id uuid,p_roles text[])
returns boolean language sql stable security definer set search_path=pg_catalog,public,private
as $$ select exists(select 1 from public.restaurant_staff s where s.restaurant_id=p_restaurant_id
 and s.user_id=(select auth.uid()) and s.is_active and s.role=any(p_roles)
 and coalesce(s.permissions,private.staff_default_permissions(s.role)) ? 't-orders'
 and (s.branch_id is null or s.branch_id is not distinct from p_branch_id)); $$;
revoke all on function private.staff_can_access_order(uuid,uuid,text[]) from public,anon,authenticated;

-- Extend the owner-only staff list RPC with each member's saved permissions.
drop function if exists public.get_restaurant_staff(uuid);
create function public.get_restaurant_staff(p_restaurant_id uuid)
returns table(id uuid,email text,role text,branch_id uuid,is_active boolean,permissions jsonb)
language plpgsql stable security definer set search_path=pg_catalog,public,auth,private
as $$ begin
 if not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لعرض الموظفين'; end if;
 return query select s.id,u.email,s.role,s.branch_id,s.is_active,s.permissions
 from public.restaurant_staff s join auth.users u on u.id=s.user_id
 where s.restaurant_id=p_restaurant_id order by s.created_at;
end; $$;
revoke all on function public.get_restaurant_staff(uuid) from public,anon;
grant execute on function public.get_restaurant_staff(uuid) to authenticated;

create or replace function public.get_restaurant_staff_permissions(p_restaurant_id uuid)
returns jsonb language plpgsql stable security definer set search_path=pg_catalog,public,private
as $$ declare v_permissions jsonb; begin
 select coalesce(s.permissions,private.staff_default_permissions(s.role)) into v_permissions
 from public.restaurant_staff s where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active;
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
 if p_role='manager' then
   if p_permissions is null or jsonb_typeof(p_permissions)<>'array' or jsonb_array_length(p_permissions)=0 then raise exception 'حدد قسماً واحداً على الأقل'; end if;
   v_allowed:=array['t-orders','t-kitchen','t-issues','t-reviews','t-reports','t-branches','t-delivery','t-coupons','t-loyalty','t-offers','t-panel-theme','t-site-theme','t-info','t-media','t-colors','t-tpl','t-cats','t-items'];
   if exists(select 1 from jsonb_array_elements_text(p_permissions) as p(tab) where not (p.tab=any(v_allowed))) then raise exception 'توجد صلاحية قسم غير معتمدة'; end if;
   if (p_permissions ? 't-kitchen' or p_permissions ? 't-reports') and not (p_permissions ? 't-orders') then raise exception 'صلاحية المطبخ والتقارير تتطلب صلاحية الطلبات'; end if;
 else p_permissions:=private.staff_default_permissions(p_role);
 end if;
 update public.restaurant_staff set role=p_role,branch_id=p_branch_id,permissions=p_permissions,updated_at=now()
 where id=p_staff_id and restaurant_id=v_staff.restaurant_id;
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
 or private.staff_can_access_order(restaurant_id,branch_id,array['manager']));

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
