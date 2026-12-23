begin;

-- A business approval creates the restaurant and its empty menu only.
-- Subscription activation is a separate, explicit owner request + super-admin decision.
create or replace function public.approve_restaurant_application(p_application_id uuid)
returns table(restaurant_id uuid, slug text)
language plpgsql
security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare
  v_app public.restaurant_applications%rowtype;
  v_restaurant_id uuid;
  v_now timestamptz := now();
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  select * into v_app from public.restaurant_applications
    where id=p_application_id and status='pending' for update;
  if not found then raise exception 'Application not found or already reviewed'; end if;
  if exists(select 1 from public.restaurants r where r.slug=v_app.requested_slug) then
    raise exception 'Requested restaurant link is already in use';
  end if;

  insert into public.restaurants(name,slug,owner_id)
    values(v_app.business_name,v_app.requested_slug,v_app.user_id)
    returning id into v_restaurant_id;

  -- Super-admin bypasses the owner subscription menu trigger for this empty bootstrap row.
  insert into public.restaurant_menus(restaurant_id,data,updated_at)
    values(v_restaurant_id,jsonb_build_object(
      'restaurant',jsonb_build_object('name',v_app.business_name,'phone',v_app.phone,
        'whatsapp',regexp_replace(v_app.phone,'\\D','','g'),'currency','د.ع',
        'hours','09:00 - 23:59','orderingEnabled',true),
      'categories','[]'::jsonb,'items','[]'::jsonb),v_now);

  update public.restaurant_applications set status='approved',reviewed_by=auth.uid(),
    reviewed_at=v_now,updated_at=v_now where id=v_app.id;
  return query select v_restaurant_id,v_app.requested_slug;
end;
$function$;

-- Pending requests are separate from entitlements: current paid/trial access remains intact
-- until an explicit approval/payment confirmation activates the requested plan.
create table if not exists public.restaurant_subscription_requests (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  requested_by uuid not null references auth.users(id),
  request_type text not null check (request_type in ('trial','paid')),
  plan_type text not null check (plan_type in ('trial','basic','pro','premium')),
  billing_period text not null default 'monthly' check (billing_period in ('monthly','yearly')),
  status text not null default 'pending' check (status in ('pending','approved','rejected','cancelled')),
  payment_status text not null default 'pending' check (payment_status in ('pending','not_required','paid')),
  payment_method text not null default 'cash' check (payment_method in ('cash','master')),
  payment_note text,
  requested_at timestamptz not null default now(),
  reviewed_by uuid references auth.users(id),
  reviewed_at timestamptz,
  activated_at timestamptz,
  expires_at timestamptz,
  constraint restaurant_subscription_request_type_plan_check check (
    (request_type='trial' and plan_type='trial' and payment_status in ('pending','not_required'))
    or (request_type='paid' and plan_type in ('basic','pro','premium'))
  )
);

create unique index if not exists restaurant_subscription_requests_one_pending_per_restaurant
  on public.restaurant_subscription_requests(restaurant_id) where status='pending';
create index if not exists restaurant_subscription_requests_requested_at_idx
  on public.restaurant_subscription_requests(requested_at desc);
alter table public.restaurant_subscription_requests enable row level security;
revoke all on public.restaurant_subscription_requests from anon, public;
grant select on public.restaurant_subscription_requests to authenticated;
drop policy if exists restaurant_subscription_requests_owner_or_superadmin_select on public.restaurant_subscription_requests;
create policy restaurant_subscription_requests_owner_or_superadmin_select
  on public.restaurant_subscription_requests for select to authenticated
  using (
    public.is_super_admin()
    or exists(select 1 from public.restaurants r
      where r.id=restaurant_id and r.owner_id=auth.uid())
  );

drop function if exists public.request_restaurant_plan(uuid,text,text);

create function public.request_restaurant_plan(
  p_restaurant_id uuid,p_plan_type text,p_billing_period text
)
returns uuid
language plpgsql security definer
set search_path=pg_catalog,public,private
as $function$
declare v_owner uuid; v_request_id uuid;
begin
  if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً'; end if;
  if p_plan_type not in ('basic','pro','premium') then raise exception 'الباقة المختارة غير صالحة'; end if;
  if p_billing_period not in ('monthly','yearly') then raise exception 'مدة الاشتراك غير صالحة'; end if;
  select owner_id into v_owner from public.restaurants where id=p_restaurant_id;
  if not found then raise exception 'المطعم غير موجود'; end if;
  if v_owner is distinct from auth.uid() then raise exception 'غير مخول لطلب اشتراك هذا المطعم'; end if;
  insert into public.restaurant_subscription_requests(
    restaurant_id,requested_by,request_type,plan_type,billing_period,payment_status,payment_method,payment_note
  ) values(
    p_restaurant_id,auth.uid(),'paid',p_plan_type,p_billing_period,'pending','cash',
    'طلب باقة '||p_plan_type||' ('||case when p_billing_period='yearly' then 'سنوي' else 'شهري' end||') — بانتظار مراجعة الإدارة وتأكيد الدفع'
  ) returning id into v_request_id;
  return v_request_id;
exception when unique_violation then
  raise exception 'لديك طلب اشتراك قيد المراجعة بالفعل؛ انتظر قرار الإدارة أو تواصل معها';
end;
$function$;
revoke all on function public.request_restaurant_plan(uuid,text,text) from public,anon;
grant execute on function public.request_restaurant_plan(uuid,text,text) to authenticated;

create or replace function public.request_restaurant_trial(p_restaurant_id uuid)
returns uuid
language plpgsql security definer
set search_path=pg_catalog,public,private
as $function$
declare v_owner uuid; v_request_id uuid; v_sub public.subscriptions%rowtype;
begin
  if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً'; end if;
  select owner_id into v_owner from public.restaurants where id=p_restaurant_id;
  if not found then raise exception 'المطعم غير موجود'; end if;
  if v_owner is distinct from auth.uid() then raise exception 'غير مخول لطلب تجربة هذا المطعم'; end if;
  select * into v_sub from public.subscriptions where restaurant_id=p_restaurant_id for update;
  if v_sub.trial_started_at is not null
     or exists(select 1 from public.restaurant_subscription_requests
       where restaurant_id=p_restaurant_id and request_type='trial' and status='approved') then
    raise exception 'سبق تفعيل التجربة المجانية لهذا المطعم؛ لا يمكن طلب تجربة ثانية';
  end if;
  if v_sub.status in ('active','suspended') and coalesce(
      case when v_sub.plan_type='trial' then v_sub.trial_ends_at else v_sub.expires_at end,
      '-infinity'::timestamptz)>now()
  then raise exception 'لديك اشتراك فعال أو موقوف مؤقتاً بمدة متبقية؛ لا يمكن طلب تجربة أخرى'; end if;
  insert into public.restaurant_subscription_requests(
    restaurant_id,requested_by,request_type,plan_type,billing_period,payment_status,payment_method,payment_note
  ) values(
    p_restaurant_id,auth.uid(),'trial','trial','monthly','not_required','cash',
    'طلب تفعيل تجربة مجانية لمدة 7 أيام — بانتظار موافقة الإدارة'
  ) returning id into v_request_id;
  return v_request_id;
exception when unique_violation then
  raise exception 'لديك طلب اشتراك قيد المراجعة بالفعل؛ انتظر قرار الإدارة';
end;
$function$;
revoke all on function public.request_restaurant_trial(uuid) from public,anon;
grant execute on function public.request_restaurant_trial(uuid) to authenticated;

create or replace function public.create_superadmin_subscription_request(
  p_restaurant_id uuid,p_plan_type text,p_billing_period text
)
returns uuid language plpgsql security definer
set search_path=pg_catalog,public,private
as $function$
declare v_request_id uuid;
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  if p_plan_type not in ('basic','pro','premium') or p_billing_period not in ('monthly','yearly') then
    raise exception 'بيانات الباقة أو المدة غير صالحة';
  end if;
  if not exists(select 1 from public.restaurants where id=p_restaurant_id) then raise exception 'المطعم غير موجود'; end if;
  insert into public.restaurant_subscription_requests(
    restaurant_id,requested_by,request_type,plan_type,billing_period,payment_status,payment_method,payment_note
  ) values(
    p_restaurant_id,auth.uid(),'paid',p_plan_type,p_billing_period,'pending','cash',
    'طلب تفعيل إداري — بانتظار تأكيد استلام المبلغ'
  ) returning id into v_request_id;
  return v_request_id;
exception when unique_violation then
  raise exception 'يوجد طلب اشتراك قيد المراجعة لهذا المطعم بالفعل';
end;
$function$;
revoke all on function public.create_superadmin_subscription_request(uuid,text,text) from public,anon;
grant execute on function public.create_superadmin_subscription_request(uuid,text,text) to authenticated;

create or replace function public.activate_restaurant_trial(p_restaurant_id uuid)
returns timestamptz language plpgsql security definer
set search_path=pg_catalog,public,private
as $function$
declare v_sub public.subscriptions%rowtype; v_req public.restaurant_subscription_requests%rowtype;
  v_start timestamptz:=now(); v_end timestamptz:=now()+interval '7 days';
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  if not exists(select 1 from public.restaurants where id=p_restaurant_id) then raise exception 'المطعم غير موجود'; end if;
  select * into v_sub from public.subscriptions where restaurant_id=p_restaurant_id for update;
  if v_sub.trial_started_at is not null
     or exists(select 1 from public.restaurant_subscription_requests
       where restaurant_id=p_restaurant_id and request_type='trial' and status='approved') then
    raise exception 'سبق تفعيل التجربة المجانية لهذا المطعم؛ لا يمكن تفعيل تجربة ثانية';
  end if;
  if v_sub.status in ('active','suspended') and coalesce(
    case when v_sub.plan_type='trial' then v_sub.trial_ends_at else v_sub.expires_at end,
    '-infinity'::timestamptz)>v_start
  then raise exception 'لدى المطعم اشتراك فعال أو موقوف مؤقتاً بمدة متبقية'; end if;
  select * into v_req from public.restaurant_subscription_requests
    where restaurant_id=p_restaurant_id and status='pending' for update;
  if found and v_req.request_type<>'trial' then raise exception 'يوجد طلب باقة مدفوعة قيد المراجعة؛ ارفضه أولاً قبل تفعيل التجربة'; end if;
  if found then
    update public.restaurant_subscription_requests set status='approved',payment_status='not_required',
      reviewed_by=auth.uid(),reviewed_at=v_start,activated_at=v_start,expires_at=v_end
      where id=v_req.id;
  else
    insert into public.restaurant_subscription_requests(
      restaurant_id,requested_by,request_type,plan_type,status,payment_status,reviewed_by,reviewed_at,activated_at,expires_at,payment_note
    ) select p_restaurant_id,owner_id,'trial','trial','approved','not_required',auth.uid(),v_start,v_start,v_end,
      'تفعيل تجربة مجانية يدوياً من الإدارة العليا لمدة 7 أيام'
      from public.restaurants where id=p_restaurant_id;
  end if;
  insert into public.subscriptions(
    restaurant_id,plan_type,billing_period,status,trial_started_at,trial_ends_at,expires_at,
    payment_status,payment_method,payment_note
  ) values(p_restaurant_id,'trial','monthly','active',v_start,v_end,v_end,'pending','cash',
    'تجربة مجانية لمدة 7 أيام — فُعّلت بموافقة الإدارة')
  on conflict(restaurant_id) do update set plan_type='trial',billing_period='monthly',status='active',
    trial_started_at=excluded.trial_started_at,trial_ends_at=excluded.trial_ends_at,expires_at=excluded.expires_at,
    payment_status='pending',payment_method='cash',payment_note=excluded.payment_note,updated_at=v_start;
  return v_end;
end;
$function$;
revoke all on function public.activate_restaurant_trial(uuid) from public,anon;
grant execute on function public.activate_restaurant_trial(uuid) to authenticated;

create or replace function public.update_superadmin_subscription_request_note(
  p_request_id uuid,p_payment_method text,p_payment_note text
)
returns void language plpgsql security definer
set search_path=pg_catalog,public,private
as $function$
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  if p_payment_method not in ('cash','master') then raise exception 'طريقة الدفع غير صالحة'; end if;
  update public.restaurant_subscription_requests set payment_method=p_payment_method,
    payment_note=left(coalesce(p_payment_note,''),1000)
  where id=p_request_id and status='pending' and request_type='paid';
  if not found then raise exception 'طلب الباقة غير موجود أو تمت مراجعته'; end if;
end;
$function$;
revoke all on function public.update_superadmin_subscription_request_note(uuid,text,text) from public,anon;
grant execute on function public.update_superadmin_subscription_request_note(uuid,text,text) to authenticated;

create or replace function public.confirm_restaurant_subscription_request_payment(p_request_id uuid)
returns timestamptz language plpgsql security definer
set search_path=pg_catalog,public,private
as $function$
declare v_req public.restaurant_subscription_requests%rowtype; v_sub public.subscriptions%rowtype;
  v_start timestamptz:=now(); v_end timestamptz;
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  select * into v_req from public.restaurant_subscription_requests where id=p_request_id for update;
  if not found or v_req.status<>'pending' or v_req.request_type<>'paid' then
    raise exception 'طلب الباقة غير موجود أو تمت مراجعته مسبقاً';
  end if;
  select * into v_sub from public.subscriptions where restaurant_id=v_req.restaurant_id for update;
  if found and v_sub.plan_type=v_req.plan_type and v_sub.billing_period=v_req.billing_period
    and v_sub.status='active' and v_sub.payment_status='paid' and v_sub.expires_at>v_start then
    v_start:=v_sub.expires_at;
  end if;
  v_end:=v_start+case when v_req.billing_period='yearly' then interval '1 year' else interval '1 month' end;
  insert into public.subscriptions(
    restaurant_id,plan_type,billing_period,status,expires_at,trial_started_at,trial_ends_at,
    payment_status,payment_method,payment_note
  ) values(v_req.restaurant_id,v_req.plan_type,v_req.billing_period,'active',v_end,null,null,
    'paid',v_req.payment_method,coalesce(v_req.payment_note,'تم تأكيد استلام المبلغ'))
  on conflict(restaurant_id) do update set plan_type=excluded.plan_type,billing_period=excluded.billing_period,
    status='active',expires_at=excluded.expires_at,trial_started_at=null,trial_ends_at=null,
    payment_status='paid',payment_method=excluded.payment_method,payment_note=excluded.payment_note,updated_at=now();
  update public.restaurant_subscription_requests set status='approved',payment_status='paid',
    reviewed_by=auth.uid(),reviewed_at=now(),activated_at=now(),expires_at=v_end
  where id=v_req.id;
  return v_end;
end;
$function$;
revoke all on function public.confirm_restaurant_subscription_request_payment(uuid) from public,anon;
grant execute on function public.confirm_restaurant_subscription_request_payment(uuid) to authenticated;

create or replace function public.reject_restaurant_subscription_request(p_request_id uuid,p_note text default null)
returns void language plpgsql security definer
set search_path=pg_catalog,public,private
as $function$
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  update public.restaurant_subscription_requests set status='rejected',reviewed_by=auth.uid(),
    reviewed_at=now(),payment_note=left(coalesce(p_note,payment_note,''),1000)
  where id=p_request_id and status='pending';
  if not found then raise exception 'طلب الاشتراك غير موجود أو تمت مراجعته مسبقاً'; end if;
end;
$function$;
revoke all on function public.reject_restaurant_subscription_request(uuid,text) from public,anon;
grant execute on function public.reject_restaurant_subscription_request(uuid,text) to authenticated;

commit;
