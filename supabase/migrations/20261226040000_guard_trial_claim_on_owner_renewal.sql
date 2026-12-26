begin;

create or replace function public.request_restaurant_trial(p_restaurant_id uuid)
returns uuid
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'private'
as $function$
declare
  v_owner uuid;
  v_request_id uuid;
  v_sub public.subscriptions%rowtype;
begin
  if auth.uid() is null then
    raise exception 'يجب تسجيل الدخول أولاً';
  end if;

  select owner_id into v_owner
  from public.restaurants
  where id = p_restaurant_id;

  if not found then
    raise exception 'المطعم غير موجود';
  end if;

  if v_owner is distinct from auth.uid() then
    raise exception 'غير مخول لطلب تجربة هذا المطعم';
  end if;

  -- Trial eligibility is account-wide and survives restaurant data cleanup.
  if exists (
    select 1
    from private.restaurant_trial_claims c
    where c.user_id = auth.uid()
  ) then
    raise exception 'هذا الحساب استخدم التجربة المجانية سابقاً؛ لا يمكن طلب تجربة ثانية. يمكنك اختيار إحدى الباقات المدفوعة.';
  end if;

  select * into v_sub
  from public.subscriptions
  where restaurant_id = p_restaurant_id
  for update;

  if v_sub.trial_started_at is not null
     or exists (
       select 1
       from public.restaurant_subscription_requests
       where restaurant_id = p_restaurant_id
         and request_type = 'trial'
         and status = 'approved'
     ) then
    raise exception 'سبق تفعيل التجربة المجانية لهذا المطعم؛ لا يمكن طلب تجربة ثانية';
  end if;

  if v_sub.status in ('active', 'suspended')
     and coalesce(
       case when v_sub.plan_type = 'trial' then v_sub.trial_ends_at else v_sub.expires_at end,
       '-infinity'::timestamptz
     ) > now() then
    raise exception 'لديك اشتراك فعال أو موقوف مؤقتاً بمدة متبقية؛ لا يمكن طلب تجربة أخرى';
  end if;

  insert into public.restaurant_subscription_requests(
    restaurant_id, requested_by, request_type, plan_type, billing_period,
    payment_status, payment_method, payment_note
  ) values (
    p_restaurant_id, auth.uid(), 'trial', 'trial', 'monthly',
    'not_required', 'cash',
    'طلب تفعيل تجربة مجانية لمدة 7 أيام — بانتظار موافقة الإدارة'
  )
  returning id into v_request_id;

  return v_request_id;
exception
  when unique_violation then
    raise exception 'لديك طلب اشتراك قيد المراجعة بالفعل؛ انتظر قرار الإدارة';
end;
$function$;

create or replace function public.activate_restaurant_trial(p_restaurant_id uuid)
returns timestamptz
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'private'
as $function$
declare
  v_sub public.subscriptions%rowtype;
  v_req public.restaurant_subscription_requests%rowtype;
  v_start timestamptz := now();
  v_end timestamptz := now() + interval '7 days';
begin
  if not public.is_super_admin() then
    raise exception 'Not authorized';
  end if;

  if not exists (
    select 1 from public.restaurants where id = p_restaurant_id
  ) then
    raise exception 'المطعم غير موجود';
  end if;

  if exists (
    select 1
    from private.restaurant_trial_claims c
    join public.restaurants r on r.owner_id = c.user_id
    where r.id = p_restaurant_id
  ) then
    raise exception 'سبق لهذا الحساب استخدام التجربة المجانية؛ لا يمكن تفعيل تجربة ثانية';
  end if;

  select * into v_sub
  from public.subscriptions
  where restaurant_id = p_restaurant_id
  for update;

  if v_sub.trial_started_at is not null
     or exists (
       select 1
       from public.restaurant_subscription_requests
       where restaurant_id = p_restaurant_id
         and request_type = 'trial'
         and status = 'approved'
     ) then
    raise exception 'سبق تفعيل التجربة المجانية لهذا المطعم؛ لا يمكن تفعيل تجربة ثانية';
  end if;

  if v_sub.status in ('active', 'suspended') and coalesce(
    case when v_sub.plan_type = 'trial' then v_sub.trial_ends_at else v_sub.expires_at end,
    '-infinity'::timestamptz
  ) > v_start then
    raise exception 'لدى المطعم اشتراك فعال أو موقوف مؤقتاً بمدة متبقية';
  end if;

  select * into v_req
  from public.restaurant_subscription_requests
  where restaurant_id = p_restaurant_id and status = 'pending'
  for update;

  if found and v_req.request_type <> 'trial' then
    raise exception 'يوجد طلب باقة مدفوعة قيد المراجعة؛ ارفضه أولاً قبل تفعيل التجربة';
  end if;

  if found then
    update public.restaurant_subscription_requests
    set status = 'approved', payment_status = 'not_required',
        reviewed_by = auth.uid(), reviewed_at = v_start,
        activated_at = v_start, expires_at = v_end
    where id = v_req.id;
  else
    insert into public.restaurant_subscription_requests(
      restaurant_id, requested_by, request_type, plan_type, status,
      payment_status, reviewed_by, reviewed_at, activated_at, expires_at, payment_note
    )
    select p_restaurant_id, owner_id, 'trial', 'trial', 'approved',
           'not_required', auth.uid(), v_start, v_start, v_end,
           'تفعيل تجربة مجانية يدوياً من الإدارة العليا لمدة 7 أيام'
    from public.restaurants
    where id = p_restaurant_id;
  end if;

  insert into public.subscriptions(
    restaurant_id, plan_type, billing_period, status,
    trial_started_at, trial_ends_at, expires_at,
    payment_status, payment_method, payment_note
  ) values (
    p_restaurant_id, 'trial', 'monthly', 'active',
    v_start, v_end, v_end, 'pending', 'cash',
    'تجربة مجانية لمدة 7 أيام — فُعّلت بموافقة الإدارة'
  )
  on conflict (restaurant_id) do update
  set plan_type = 'trial', billing_period = 'monthly', status = 'active',
      trial_started_at = excluded.trial_started_at,
      trial_ends_at = excluded.trial_ends_at,
      expires_at = excluded.expires_at,
      payment_status = 'pending', payment_method = 'cash',
      payment_note = excluded.payment_note, updated_at = v_start;

  insert into private.restaurant_trial_claims(user_id, restaurant_id, claimed_at)
  select owner_id, p_restaurant_id, v_start
  from public.restaurants
  where id = p_restaurant_id
  on conflict (user_id) do nothing;

  return v_end;
end;
$function$;

commit;