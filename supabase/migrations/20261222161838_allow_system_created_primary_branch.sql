
create or replace function private.enforce_restaurant_resource_limits()
returns trigger language plpgsql security definer set search_path=pg_catalog,public,private
as $$
declare v_owner uuid;v_limit integer;v_count integer;
begin
 if tg_table_name='restaurant_branches' then
  select owner_id into v_owner from public.restaurants where id=new.restaurant_id;
  if v_owner is distinct from auth.uid() and not public.is_super_admin()
     and not (auth.uid() is null and new.slug='main' and tg_op='INSERT') then
    raise exception 'غير مخول لإدارة الفروع';
  end if;
  if new.is_active then
   select max_branches into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
   select count(*)::integer into v_count from public.restaurant_branches b where b.restaurant_id=new.restaurant_id and b.is_active and (tg_op<>'UPDATE' or b.id<>new.id);
   if v_count>=v_limit then raise exception 'وصلت حد الفروع في باقتك: الحد %',v_limit;end if;
  end if;
 elsif tg_table_name='restaurant_staff' then
  select owner_id into v_owner from public.restaurants where id=new.restaurant_id;
  if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة الموظفين';end if;
  if new.is_active then
   select max_staff into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
   select count(*)::integer into v_count from public.restaurant_staff s where s.restaurant_id=new.restaurant_id and s.is_active and (tg_op<>'UPDATE' or s.id<>new.id);
   if v_count>=v_limit then raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit;end if;
  end if;
 elsif tg_table_name='restaurant_offers' then
  select owner_id into v_owner from public.restaurants where id=new.restaurant_id;
  if v_owner is distinct from auth.uid() and not public.is_super_admin() then raise exception 'غير مخول لإدارة العروض';end if;
  if new.is_active then
   select max_active_offers into v_limit from private.restaurant_plan_resource_limits(new.restaurant_id);
   if v_limit=0 then raise exception 'العروض متاحة ابتداءً من باقة Pro';end if;
   if v_limit is not null then
    select count(*)::integer into v_count from public.restaurant_offers o where o.restaurant_id=new.restaurant_id and o.is_active and (tg_op<>'UPDATE' or o.id<>new.id);
    if v_count>=v_limit then raise exception 'وصلت الحد الأقصى للعروض النشطة: %',v_limit;end if;
   end if;
  end if;
 end if;
 new.updated_at=now();return new;
end;
$$;

