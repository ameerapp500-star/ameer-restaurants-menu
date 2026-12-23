
-- Expired trials and unpaid/expired subscriptions must not create or reactivate staff,
-- branches, or offers even if a client bypasses the disabled UI.
create or replace function private.enforce_restaurant_resource_limits()
returns trigger
language plpgsql
security definer
set search_path=pg_catalog,public,private
as $$
declare
 v_owner uuid;
 v_limit integer;
 v_count integer;
 v_plan text;
 v_sub_status text;
 v_payment_status text;
 v_expires timestamptz;
 v_trial_ends timestamptz;
begin
 select r.owner_id,s.plan_type,s.status,s.payment_status,s.expires_at,s.trial_ends_at
 into v_owner,v_plan,v_sub_status,v_payment_status,v_expires,v_trial_ends
 from public.restaurants r
 left join public.subscriptions s on s.restaurant_id=r.id
 where r.id=new.restaurant_id;

 if v_owner is null then raise exception 'المطعم غير موجود'; end if;

 if tg_table_name='restaurant_branches' then
  if v_owner is distinct from auth.uid() and not public.is_super_admin()
   and not(auth.uid() is null and new.slug='main' and tg_op='INSERT') then
   raise exception 'غير مخول لإدارة الفروع';
  end if;
 elsif tg_table_name='restaurant_staff' or tg_table_name='restaurant_offers' then
  if v_owner is distinct from auth.uid() and not public.is_super_admin() then
   raise exception 'غير مخول لإدارة موارد المطعم';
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
end;
$$;
revoke all on function private.enforce_restaurant_resource_limits() from public,anon,authenticated;

