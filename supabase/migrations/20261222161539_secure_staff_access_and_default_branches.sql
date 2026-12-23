
create or replace function private.staff_can_access_order(p_restaurant_id uuid,p_branch_id uuid,p_roles text[])
returns boolean language sql stable security definer set search_path=pg_catalog,public
as $$
 select exists(select 1 from public.restaurant_staff s where s.restaurant_id=p_restaurant_id
 and s.user_id=(select auth.uid()) and s.is_active and s.role=any(p_roles)
 and (s.branch_id is null or s.branch_id is not distinct from p_branch_id));
$$;
revoke all on function private.staff_can_access_order(uuid,uuid,text[]) from public,anon,authenticated;

drop policy if exists restaurant_orders_staff_select on public.restaurant_orders;
create policy restaurant_orders_staff_select on public.restaurant_orders for select to authenticated
using(private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_staff_update on public.restaurant_orders;
create policy restaurant_orders_staff_update on public.restaurant_orders for update to authenticated
using(private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']))
with check(private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_staff_delete on public.restaurant_orders;
create policy restaurant_orders_staff_delete on public.restaurant_orders for delete to authenticated
using(private.staff_can_access_order(restaurant_id,branch_id,array['manager']));

create or replace function private.enforce_restaurant_menu_plan_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private
as $$
declare v_owner uuid; v_max_items integer; v_count integer; v_role text; v_sub_status text; v_payment_status text; v_expires timestamptz; v_trial_ends timestamptz;
begin
 select r.owner_id,s.status,s.payment_status,s.expires_at,s.trial_ends_at into v_owner,v_sub_status,v_payment_status,v_expires,v_trial_ends
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id where r.id=new.restaurant_id;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then
   select role into v_role from public.restaurant_staff where restaurant_id=new.restaurant_id and user_id=(select auth.uid()) and is_active;
   if v_role not in ('manager','menu_editor') then raise exception 'غير مخول لتعديل المنيو'; end if;
 end if;
 if v_sub_status is distinct from 'active'
 or (coalesce((select plan_type from public.subscriptions where restaurant_id=new.restaurant_id),'trial')='trial' and coalesce(v_trial_ends,v_expires,'-infinity'::timestamptz)<=now())
 or (coalesce((select plan_type from public.subscriptions where restaurant_id=new.restaurant_id),'trial')<>'trial' and (v_payment_status is distinct from 'paid' or coalesce(v_expires,'-infinity'::timestamptz)<=now())) then
   raise exception 'الاشتراك غير فعال أو بانتظار تأكيد الدفع';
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
declare v_slug text; v_owner uuid; v_restaurant_id uuid; v_max_images integer; v_count integer; v_role text; v_sub_status text; v_payment_status text; v_expires timestamptz; v_trial_ends timestamptz; v_plan text;
begin
 if new.bucket_id<>'menu-media' then return new; end if;
 if (storage.foldername(new.name))[1]<>'restaurants' or coalesce((storage.foldername(new.name))[2],'')='' then raise exception 'مسار الصورة غير صالح'; end if;
 v_slug:=(storage.foldername(new.name))[2];
 select r.id,r.owner_id,s.status,s.payment_status,s.expires_at,s.trial_ends_at,s.plan_type
 into v_restaurant_id,v_owner,v_sub_status,v_payment_status,v_expires,v_trial_ends,v_plan
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id where r.slug=v_slug;
 if v_restaurant_id is null then raise exception 'المطعم غير موجود'; end if;
 if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then
   select role into v_role from public.restaurant_staff where restaurant_id=v_restaurant_id and user_id=(select auth.uid()) and is_active;
   if v_role not in ('manager','menu_editor') then raise exception 'غير مخول لرفع الصور'; end if;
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
end;
$$;

drop policy if exists menu_media_owner_upload on storage.objects;
create policy menu_media_owner_upload on storage.objects for insert to authenticated
with check(bucket_id='menu-media' and (
 public.is_super_admin() or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid()))
 or exists(select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id where r.slug=(storage.foldername(storage.objects.name))[2] and s.user_id=(select auth.uid()) and s.is_active and s.role in ('manager','menu_editor'))
));
drop policy if exists menu_media_owner_update on storage.objects;
create policy menu_media_owner_update on storage.objects for update to authenticated
using(bucket_id='menu-media' and (
 public.is_super_admin() or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid()))
 or exists(select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id where r.slug=(storage.foldername(storage.objects.name))[2] and s.user_id=(select auth.uid()) and s.is_active and s.role in ('manager','menu_editor'))
))
with check(bucket_id='menu-media' and (
 public.is_super_admin() or exists(select 1 from public.restaurants r where r.slug=(storage.foldername(storage.objects.name))[2] and r.owner_id=(select auth.uid()))
 or exists(select 1 from public.restaurant_staff s join public.restaurants r on r.id=s.restaurant_id where r.slug=(storage.foldername(storage.objects.name))[2] and s.user_id=(select auth.uid()) and s.is_active and s.role in ('manager','menu_editor'))
));

create or replace function public.get_restaurant_staff(p_restaurant_id uuid)
returns table(id uuid,email text,role text,branch_id uuid,is_active boolean)
language plpgsql stable security definer set search_path=pg_catalog,public,auth,private
as $$
begin
 if not private.is_restaurant_owner_or_admin(p_restaurant_id) then raise exception 'غير مخول لعرض الموظفين'; end if;
 return query select s.id,u.email,s.role,s.branch_id,s.is_active
 from public.restaurant_staff s join auth.users u on u.id=s.user_id
 where s.restaurant_id=p_restaurant_id order by s.created_at;
end;
$$;
revoke all on function public.get_restaurant_staff(uuid) from public,anon;
grant execute on function public.get_restaurant_staff(uuid) to authenticated;

create or replace function private.create_primary_branch()
returns trigger language plpgsql security definer set search_path=pg_catalog,public
as $$
begin
 insert into public.restaurant_branches(restaurant_id,name,slug) values(new.id,'الفرع الرئيسي','main')
 on conflict(restaurant_id,slug) do nothing;
 return new;
end;
$$;
drop trigger if exists create_primary_branch_after_restaurant on public.restaurants;
create trigger create_primary_branch_after_restaurant after insert on public.restaurants
for each row execute function private.create_primary_branch();
revoke all on function private.create_primary_branch() from public,anon,authenticated;

