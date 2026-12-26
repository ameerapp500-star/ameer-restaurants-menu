begin;

-- A trial is a one-time account benefit. Keep this ledger outside tenant cleanup:
-- clearing a restaurant must never reset a user's trial eligibility.
create table if not exists private.restaurant_trial_claims (
  user_id uuid primary key references auth.users(id) on delete cascade,
  restaurant_id uuid,
  claimed_at timestamptz not null default now()
);

revoke all on table private.restaurant_trial_claims from public, anon, authenticated;

-- Existing restaurant owners have already passed onboarding; do not grant them
-- another trial merely because their restaurant data/subscription was cleared.
insert into private.restaurant_trial_claims(user_id, restaurant_id, claimed_at)
select r.owner_id, r.id, coalesce(s.trial_started_at, s.created_at, now())
from public.restaurants r
left join lateral (
  select sub.trial_started_at, sub.created_at
  from public.subscriptions sub
  where sub.restaurant_id = r.id and sub.plan_type = 'trial'
  order by sub.created_at desc
  limit 1
) s on true
where r.owner_id is not null
on conflict (user_id) do nothing;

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
set search_path to 'pg_catalog', 'public', 'private', 'pg_temp'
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

  if p_plan_type = 'trial' and exists (
    select 1 from private.restaurant_trial_claims c where c.user_id = auth.uid()
  ) then
    raise exception 'لقد استخدمت التجربة المجانية سابقاً، ولا يمكن طلبها مرة ثانية. يمكنك اختيار إحدى الباقات المدفوعة.';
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

create or replace function public.approve_restaurant_application(p_application_id uuid)
returns table(restaurant_id uuid, slug text)
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'private', 'pg_temp'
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
  if v_app.plan_type is null then raise exception 'يجب على صاحب الطلب استكمال اختيار الباقة أولاً'; end if;
  if v_app.plan_type in ('basic','pro','premium') and v_app.payment_status is distinct from 'paid' then
    raise exception 'لا يمكن تفعيل الباقة قبل تأكيد استلام التحويل عبر واتساب';
  end if;
  if v_app.plan_type='trial' and exists (
    select 1 from private.restaurant_trial_claims c where c.user_id=v_app.user_id
  ) then
    raise exception 'هذا الحساب استخدم التجربة المجانية سابقاً؛ لا يمكن تفعيل تجربة ثانية.';
  end if;
  if exists(select 1 from public.restaurants r where r.slug=v_app.requested_slug) then
    raise exception 'رابط المطعم مستخدم بالفعل';
  end if;

  insert into public.restaurants(name,slug,owner_id)
    values(v_app.business_name,v_app.requested_slug,v_app.user_id)
    returning id into v_restaurant_id;

  if v_app.plan_type='trial' then
    v_expires:=v_now+interval '7 days';
    v_request_type:='trial';
    v_request_payment_status:='not_required';
    v_payment_note:='تجربة مجانية لمدة 7 أيام — فُعّلت بموافقة الإدارة العليا';
    insert into private.restaurant_trial_claims(user_id,restaurant_id,claimed_at)
      values(v_app.user_id,v_restaurant_id,v_now);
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
      restaurant_id,plan_type,billing_period,status,expires_at,payment_status,payment_method,payment_note
    ) values(v_restaurant_id,v_app.plan_type,v_app.billing_period,'active',v_expires,
      'paid','master',v_payment_note);
  end if;

  insert into public.restaurant_menus(restaurant_id,data,updated_at)
    values(v_restaurant_id,jsonb_build_object(
      'restaurant',jsonb_build_object('name',v_app.business_name,'phone',v_app.phone,
        'whatsapp',regexp_replace(v_app.phone,'[^0-9]','','g'),'currency','د.ع',
        'hours','09:00 - 23:59','orderingEnabled',true),
      'categories','[]'::jsonb,'items','[]'::jsonb),v_now);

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

revoke all on function public.submit_restaurant_application(text,text,text,text,text,text,text,text) from public, anon;
grant execute on function public.submit_restaurant_application(text,text,text,text,text,text,text,text) to authenticated;
revoke all on function public.approve_restaurant_application(uuid) from public, anon;
grant execute on function public.approve_restaurant_application(uuid) to authenticated;

commit;
