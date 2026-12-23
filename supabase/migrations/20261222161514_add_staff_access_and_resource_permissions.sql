
create or replace function public.get_restaurant_access(p_restaurant_id uuid)
returns text language plpgsql stable security definer
set search_path=pg_catalog,public,private
as $$
declare v_owner uuid; v_role text;
begin
 select owner_id into v_owner from public.restaurants where id=p_restaurant_id;
 if not found then return null; end if;
 if v_owner=(select auth.uid()) then return 'owner'; end if;
 if public.is_super_admin() then return 'super_admin'; end if;
 select s.role into v_role from public.restaurant_staff s
 where s.restaurant_id=p_restaurant_id and s.user_id=(select auth.uid()) and s.is_active;
 return v_role;
end;
$$;
revoke all on function public.get_restaurant_access(uuid) from public,anon;
grant execute on function public.get_restaurant_access(uuid) to authenticated;

create or replace function public.add_restaurant_staff_by_email(
 p_restaurant_id uuid,p_email text,p_role text,p_branch_id uuid default null
) returns uuid language plpgsql security definer
set search_path=pg_catalog,public,private,auth
as $$
declare v_user uuid; v_owner uuid; v_count integer; v_limit integer; v_id uuid;
begin
 select owner_id into v_owner from public.restaurants where id=p_restaurant_id;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then raise exception 'غير مخول لإضافة موظفين'; end if;
 if p_role not in ('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة'; end if;
 if p_email is null or length(trim(p_email))<5 or length(trim(p_email))>254 then raise exception 'البريد الإلكتروني غير صالح'; end if;
 select id into v_user from auth.users where lower(email)=lower(trim(p_email)) limit 1;
 if v_user is null then raise exception 'هذا البريد غير مسجل بعد. يجب على الموظف إنشاء حساب أولاً ثم أعد إضافته.'; end if;
 if v_user=v_owner then raise exception 'لا يمكن إضافة المالك كموظف'; end if;
 select max_staff into v_limit from private.restaurant_plan_resource_limits(p_restaurant_id);
 select count(*) into v_count from public.restaurant_staff where restaurant_id=p_restaurant_id and is_active and user_id<>v_user;
 if v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit; end if;
 if p_branch_id is not null and not exists(select 1 from public.restaurant_branches where id=p_branch_id and restaurant_id=p_restaurant_id and is_active) then raise exception 'الفرع المحدد غير صالح'; end if;
 insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active)
 values(p_restaurant_id,v_user,p_branch_id,p_role,true)
 on conflict(restaurant_id,user_id) do update set branch_id=excluded.branch_id,role=excluded.role,is_active=true
 returning id into v_id;
 return v_id;
end;
$$;
revoke all on function public.add_restaurant_staff_by_email(uuid,text,text,uuid) from public,anon;
grant execute on function public.add_restaurant_staff_by_email(uuid,text,text,uuid) to authenticated;

create or replace function private.enforce_restaurant_resource_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private
as $$
declare v_owner uuid; v_limit integer; v_count integer;
begin
  if tg_table_name='restaurant_branches' then
    select r.owner_id into v_owner from public.restaurants r where r.id=new.restaurant_id;
    if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة الفروع'; end if;
    if new.is_active then
      select l.max_branches into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id) l;
      select count(*)::integer into v_count from public.restaurant_branches b where b.restaurant_id=new.restaurant_id and b.is_active and (tg_op<>'UPDATE' or b.id<>new.id);
      if v_count >= v_limit then raise exception 'وصلت حد الفروع في باقتك: الحد %',v_limit; end if;
    end if;
  elsif tg_table_name='restaurant_staff' then
    select r.owner_id into v_owner from public.restaurants r where r.id=new.restaurant_id;
    if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة الموظفين'; end if;
    if new.is_active then
      select l.max_staff into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id) l;
      select count(*)::integer into v_count from public.restaurant_staff s where s.restaurant_id=new.restaurant_id and s.is_active and (tg_op<>'UPDATE' or s.id<>new.id);
      if v_count >= v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit; end if;
    end if;
  elsif tg_table_name='restaurant_offers' then
    select r.owner_id into v_owner from public.restaurants r where r.id=new.restaurant_id;
    if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة العروض'; end if;
    if new.is_active then
      select l.max_active_offers into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id) l;
      if v_limit=0 then raise exception 'العروض متاحة ابتداءً من باقة Pro'; end if;
      if v_limit is not null then
        select count(*)::integer into v_count from public.restaurant_offers o where o.restaurant_id=new.restaurant_id and o.is_active and (tg_op<>'UPDATE' or o.id<>new.id);
        if v_count >= v_limit then raise exception 'وصلت الحد الأقصى للعروض النشطة: %',v_limit; end if;
      end if;
    end if;
  end if;
  new.updated_at=now();
  return new;
end;
$$;

create or replace function private.enforce_restaurant_menu_plan_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private
as $$
declare v_owner uuid; v_plan text; v_max_items integer; v_count integer; v_role text;
begin
 select owner_id into v_owner from public.restaurants where id=new.restaurant_id;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then
   select role into v_role from public.restaurant_staff where restaurant_id=new.restaurant_id and user_id=(select auth.uid()) and is_active;
   if v_role not in ('manager','menu_editor') then raise exception 'غير مخول لتعديل المنيو'; end if;
 end if;
 if position('data:image/' in lower(new.data::text))>0 then raise exception 'ارفع الصور من معرض المنصة إلى التخزين'; end if;
 select l.max_items into v_max_items from private.plan_limits_for_restaurant(new.restaurant_id) l;
 v_count:=coalesce(jsonb_array_length(new.data->'items'),0);
 if v_max_items is not null and v_count>v_max_items then raise exception 'تجاوزت حد الأصناف في باقتك: الحد % صنفاً',v_max_items; end if;
 return new;
end;
$$;

create or replace function private.enforce_menu_media_plan_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,storage,private
as $$
declare v_slug text; v_owner uuid; v_restaurant_id uuid; v_max_images integer; v_count integer; v_role text;
begin
 if new.bucket_id<>'menu-media' then return new; end if;
 if (storage.foldername(new.name))[1]<>'restaurants' or coalesce((storage.foldername(new.name))[2],'')='' then raise exception 'مسار الصورة غير صالح'; end if;
 v_slug:=(storage.foldername(new.name))[2];
 select r.id,r.owner_id into v_restaurant_id,v_owner from public.restaurants r where r.slug=v_slug;
 if v_restaurant_id is null then raise exception 'المطعم غير موجود'; end if;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then
   select role into v_role from public.restaurant_staff where restaurant_id=v_restaurant_id and user_id=(select auth.uid()) and is_active;
   if v_role not in ('manager','menu_editor') then raise exception 'غير مخول لرفع الصور'; end if;
 end if;
 select max_images into v_max_images from private.plan_limits_for_restaurant(v_restaurant_id);
 if tg_op='UPDATE' then
   select count(*)::integer into v_count from storage.objects o where o.bucket_id='menu-media' and (storage.foldername(o.name))[2]=v_slug and o.id<>old.id and o.archived_at is null and not o.is_delete_marker;
 else
   select count(*)::integer into v_count from storage.objects o where o.bucket_id='menu-media' and (storage.foldername(o.name))[2]=v_slug and o.archived_at is null and not o.is_delete_marker;
 end if;
 if v_count>=v_max_images then raise exception 'وصلت حد الصور في باقتك: الحد % صورة',v_max_images; end if;
 return new;
end;
$$;

drop policy if exists restaurant_orders_staff_select on public.restaurant_orders;
create policy restaurant_orders_staff_select on public.restaurant_orders for select to authenticated
using(private.is_restaurant_staff(restaurant_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_staff_update on public.restaurant_orders;
create policy restaurant_orders_staff_update on public.restaurant_orders for update to authenticated
using(private.is_restaurant_staff(restaurant_id,array['manager','order_manager']))
with check(private.is_restaurant_staff(restaurant_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_staff_delete on public.restaurant_orders;
create policy restaurant_orders_staff_delete on public.restaurant_orders for delete to authenticated
using(private.is_restaurant_staff(restaurant_id,array['manager']));
drop policy if exists restaurant_menus_staff_select on public.restaurant_menus;
create policy restaurant_menus_staff_select on public.restaurant_menus for select to authenticated
using(private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']));
drop policy if exists restaurant_menus_staff_update on public.restaurant_menus;
create policy restaurant_menus_staff_update on public.restaurant_menus for update to authenticated
using(private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']))
with check(private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']));

create or replace function public.get_restaurant_plan_usage(p_restaurant_id uuid)
returns jsonb language plpgsql security definer set search_path=pg_catalog,public,storage,private
as $$
declare v_slug text; v_owner uuid; v_plan text; v_max_items integer; v_max_images integer;
 v_items integer:=0; v_images integer:=0; v_staff integer:=0; v_branches integer:=0;
 v_limits record;
begin
 select r.slug,r.owner_id into v_slug,v_owner from public.restaurants r where r.id=p_restaurant_id;
 if not found then raise exception 'المطعم غير موجود'; end if;
 if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لعرض استخدام هذا المطعم'; end if;
 select * into v_limits from private.plan_limits_for_restaurant(p_restaurant_id);
 select coalesce(jsonb_array_length(m.data->'items'),0) into v_items from public.restaurant_menus m where m.restaurant_id=p_restaurant_id;
 select count(*)::integer into v_images from storage.objects o where o.bucket_id='menu-media'
 and (storage.foldername(o.name))[1]='restaurants' and (storage.foldername(o.name))[2]=v_slug and o.archived_at is null and not o.is_delete_marker;
 select count(*)::integer into v_staff from public.restaurant_staff s where s.restaurant_id=p_restaurant_id and s.is_active;
 select count(*)::integer into v_branches from public.restaurant_branches b where b.restaurant_id=p_restaurant_id and b.is_active;
 return jsonb_build_object('plan_type',v_limits.plan_type,'items_used',coalesce(v_items,0),'item_limit',v_limits.max_items,
 'images_used',v_images,'image_limit',v_limits.max_images,'staff_used',v_staff,'staff_limit',(select max_staff from private.restaurant_plan_resource_limits(p_restaurant_id)),
 'branches_used',v_branches,'branch_limit',(select max_branches from private.restaurant_plan_resource_limits(p_restaurant_id)));
end;
$$;

