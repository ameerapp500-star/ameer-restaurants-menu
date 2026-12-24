begin;

alter table public.restaurant_applications
  add column if not exists plan_type text,
  add column if not exists billing_period text not null default 'monthly',
  add column if not exists payment_status text,
  add column if not exists requested_amount_iqd bigint,
  add column if not exists payment_confirmed_at timestamptz,
  add column if not exists payment_confirmed_by uuid references auth.users(id) on delete set null;

alter table public.restaurant_applications
  drop constraint if exists restaurant_applications_plan_type_check,
  add constraint restaurant_applications_plan_type_check
    check (plan_type is null or plan_type in ('trial','basic','pro','premium')),
  drop constraint if exists restaurant_applications_billing_period_check,
  add constraint restaurant_applications_billing_period_check
    check (billing_period in ('monthly','yearly')),
  drop constraint if exists restaurant_applications_payment_status_check,
  add constraint restaurant_applications_payment_status_check
    check (payment_status is null or payment_status in ('pending','not_required','paid')),
  drop constraint if exists restaurant_applications_requested_amount_check,
  add constraint restaurant_applications_requested_amount_check
    check (requested_amount_iqd is null or requested_amount_iqd >= 0);

create index if not exists restaurant_applications_plan_status_idx
  on public.restaurant_applications(status, plan_type, payment_status, created_at desc);

-- All new applications are submitted through a narrowly scoped RPC so the
-- selected plan, billing period, and amount are calculated by the database.
create or replace function public.submit_restaurant_application(
  p_business_name text,
  p_requested_slug text,
  p_phone text,
  p_city text,
  p_business_type text,
  p_details text,
  p_plan_type text,
  p_billing_period text
)
returns uuid
language plpgsql
security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare
  v_id uuid;
  v_email text := lower(coalesce(auth.jwt()->>'email',''));
  v_amount bigint;
  v_payment_status text;
begin
  if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً'; end if;
  if length(trim(coalesce(v_email,''))) < 5 then raise exception 'تعذر التحقق من بريد الحساب'; end if;
  if length(trim(coalesce(p_business_name,''))) not between 2 and 160
     or coalesce(p_requested_slug,'') !~ '^[a-z0-9][a-z0-9-]{1,62}$'
     or length(trim(coalesce(p_phone,''))) not between 5 and 40
     or length(trim(coalesce(p_city,''))) not between 2 and 100
     or length(trim(coalesce(p_business_type,''))) not between 2 and 100
     or length(coalesce(p_details,'')) > 1200 then
    raise exception 'يرجى إكمال معلومات المطعم بصورة صحيحة';
  end if;
  if p_plan_type is null or p_plan_type not in ('trial','basic','pro','premium') then
    raise exception 'نوع الاشتراك المختار غير صالح';
  end if;
  if p_billing_period is null or p_billing_period not in ('monthly','yearly') then
    raise exception 'مدة الاشتراك غير صالحة';
  end if;

  v_amount := case p_plan_type
    when 'basic' then case p_billing_period when 'yearly' then 200000 else 20000 end
    when 'pro' then case p_billing_period when 'yearly' then 350000 else 35000 end
    when 'premium' then case p_billing_period when 'yearly' then 500000 else 50000 end
    else null
  end;
  v_payment_status := case when p_plan_type='trial' then 'not_required' else 'pending' end;

  insert into public.restaurant_applications(
    user_id,contact_email,business_name,requested_slug,phone,city,business_type,details,
    status,plan_type,billing_period,payment_status,requested_amount_iqd
  ) values (
    auth.uid(),v_email,trim(p_business_name),lower(trim(p_requested_slug)),trim(p_phone),
    trim(p_city),trim(p_business_type),coalesce(trim(p_details),''),'pending',
    p_plan_type,p_billing_period,v_payment_status,v_amount
  ) returning id into v_id;
  return v_id;
exception
  when unique_violation then
    raise exception 'لديك طلب قيد المراجعة بالفعل أو أن رابط المطعم مستخدم';
end;
$function$;

create or replace function public.complete_pending_restaurant_application(
  p_application_id uuid,
  p_plan_type text,
  p_billing_period text
)
returns boolean
language plpgsql
security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare
  v_amount bigint;
  v_rows integer;
begin
  if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً'; end if;
  if p_plan_type is null or p_plan_type not in ('trial','basic','pro','premium')
     or p_billing_period is null or p_billing_period not in ('monthly','yearly') then
    raise exception 'نوع الاشتراك أو المدة غير صالح';
  end if;
  v_amount := case p_plan_type
    when 'basic' then case p_billing_period when 'yearly' then 200000 else 20000 end
    when 'pro' then case p_billing_period when 'yearly' then 350000 else 35000 end
    when 'premium' then case p_billing_period when 'yearly' then 500000 else 50000 end
    else null
  end;
  update public.restaurant_applications
    set plan_type=p_plan_type,billing_period=p_billing_period,
        payment_status=case when p_plan_type='trial' then 'not_required' else 'pending' end,
        requested_amount_iqd=v_amount,updated_at=now()
  where id=p_application_id and user_id=auth.uid()
    and status='pending' and plan_type is null;
  get diagnostics v_rows=row_count;
  if v_rows<>1 then
    raise exception 'لم يتم العثور على طلب قديم بانتظار استكمال اختيار الباقة';
  end if;
  return true;
end;
$function$;

-- A paid application cannot be approved until the administrator has checked
-- the transfer confirmation sent through WhatsApp and explicitly marks it paid.
create or replace function public.confirm_restaurant_application_payment(p_application_id uuid)
returns boolean
language plpgsql
security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare
  v_app public.restaurant_applications%rowtype;
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  select * into v_app from public.restaurant_applications
    where id=p_application_id and status='pending' for update;
  if not found then raise exception 'طلب الانضمام غير موجود أو تمت مراجعته'; end if;
  if v_app.plan_type is null or v_app.plan_type not in ('basic','pro','premium') then
    raise exception 'هذا الطلب لا يتطلب تأكيد دفع';
  end if;
  update public.restaurant_applications
    set payment_status='paid',payment_confirmed_at=now(),
        payment_confirmed_by=auth.uid(),updated_at=now()
  where id=v_app.id;
  return true;
end;
$function$;

-- One approval now creates the restaurant and activates exactly the plan
-- selected on the original application. Paid plans require confirmed payment.
create or replace function public.approve_restaurant_application(p_application_id uuid)
returns table(restaurant_id uuid,slug text)
language plpgsql
security definer
set search_path=pg_catalog,public,private,pg_temp
as $function$
declare
  v_app public.restaurant_applications%rowtype;
  v_restaurant_id uuid;
  v_now timestamptz := now();
  v_expires timestamptz;
  v_request_type text;
  v_request_payment_status text;
  v_payment_note text;
begin
  if not public.is_super_admin() then raise exception 'Not authorized'; end if;
  select * into v_app from public.restaurant_applications
    where id=p_application_id and status='pending' for update;
  if not found then raise exception 'طلب الانضمام غير موجود أو تمت مراجعته'; end if;
  if v_app.plan_type is null then
    raise exception 'يجب على صاحب الطلب استكمال اختيار الباقة أولاً';
  end if;
  if v_app.plan_type in ('basic','pro','premium') and v_app.payment_status is distinct from 'paid' then
    raise exception 'لا يمكن تفعيل الباقة قبل تأكيد استلام التحويل عبر واتساب';
  end if;
  if exists(select 1 from public.restaurants r where r.slug=v_app.requested_slug) then
    raise exception 'رابط المطعم مستخدم بالفعل';
  end if;

  insert into public.restaurants(name,slug,owner_id)
    values(v_app.business_name,v_app.requested_slug,v_app.user_id)
    returning id into v_restaurant_id;

  insert into public.restaurant_menus(restaurant_id,data,updated_at)
    values(v_restaurant_id,jsonb_build_object(
      'restaurant',jsonb_build_object('name',v_app.business_name,'phone',v_app.phone,
        'whatsapp',regexp_replace(v_app.phone,'[^0-9]','','g'),'currency','د.ع',
        'hours','09:00 - 23:59','orderingEnabled',true),
      'categories','[]'::jsonb,'items','[]'::jsonb),v_now);

  if v_app.plan_type='trial' then
    v_expires:=v_now+interval '7 days';
    v_request_type:='trial';
    v_request_payment_status:='not_required';
    v_payment_note:='تجربة مجانية لمدة 7 أيام — فُعّلت بموافقة الإدارة العليا';
    insert into public.subscriptions(
      restaurant_id,plan_type,billing_period,status,trial_started_at,trial_ends_at,expires_at,
      payment_status,payment_method,payment_note
    ) values(v_restaurant_id,'trial','monthly','active',v_now,v_expires,v_expires,
      'pending','cash',v_payment_note);
  else
    v_expires:=v_now+case when v_app.billing_period='yearly' then interval '1 year' else interval '1 month' end;
    v_request_type:='paid';
    v_request_payment_status:='paid';
    v_payment_note:='تم تأكيد استلام التحويل إلى حساب الماستر عبر واتساب';
    insert into public.subscriptions(
      restaurant_id,plan_type,billing_period,status,expires_at,
      payment_status,payment_method,payment_note
    ) values(v_restaurant_id,v_app.plan_type,v_app.billing_period,'active',v_expires,
      'paid','master',v_payment_note);
  end if;

  insert into public.restaurant_subscription_requests(
    restaurant_id,requested_by,request_type,plan_type,billing_period,status,payment_status,
    payment_method,payment_note,requested_at,reviewed_by,reviewed_at,activated_at,expires_at
  ) values(
    v_restaurant_id,v_app.user_id,v_request_type,v_app.plan_type,v_app.billing_period,
    'approved',v_request_payment_status,
    case when v_app.plan_type='trial' then 'cash' else 'master' end,
    v_payment_note,v_app.created_at,auth.uid(),v_now,v_now,v_expires
  );

  update public.restaurant_applications
    set status='approved',reviewed_by=auth.uid(),reviewed_at=v_now,updated_at=v_now
  where id=v_app.id;

  return query select v_restaurant_id,v_app.requested_slug;
end;
$function$;

revoke all on public.restaurant_applications from public,anon;
revoke insert on public.restaurant_applications from authenticated;
grant select on public.restaurant_applications to authenticated;

revoke all on function public.submit_restaurant_application(text,text,text,text,text,text,text,text) from public,anon;
grant execute on function public.submit_restaurant_application(text,text,text,text,text,text,text,text) to authenticated;
revoke all on function public.complete_pending_restaurant_application(uuid,text,text) from public,anon;
grant execute on function public.complete_pending_restaurant_application(uuid,text,text) to authenticated;
revoke all on function public.confirm_restaurant_application_payment(uuid) from public,anon;
grant execute on function public.confirm_restaurant_application_payment(uuid) to authenticated;
revoke all on function public.approve_restaurant_application(uuid) from public,anon;
grant execute on function public.approve_restaurant_application(uuid) to authenticated;

commit;
