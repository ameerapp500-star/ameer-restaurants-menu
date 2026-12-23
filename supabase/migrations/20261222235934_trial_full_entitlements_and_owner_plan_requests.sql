
-- Trial entitlements are fully open for the complete seven-day trial.
create or replace function private.plan_limits_for_restaurant(p_restaurant_id uuid)
returns table(plan_type text, max_items integer, max_images integer)
language sql stable security definer set search_path = pg_catalog, public
as $$
  select coalesce(s.plan_type, 'trial'),
    case coalesce(s.plan_type, 'trial')
      when 'trial' then null
      when 'premium' then null
      when 'pro' then 300
      else 150
    end,
    case coalesce(s.plan_type, 'trial')
      when 'trial' then null
      when 'premium' then 1500
      when 'pro' then 500
      else 250
    end
  from public.restaurants r
  left join public.subscriptions s on s.restaurant_id = r.id
  where r.id = p_restaurant_id;
$$;

create or replace function private.restaurant_plan_resource_limits(p_restaurant_id uuid)
returns table(plan_type text,max_staff integer,max_branches integer,max_active_offers integer)
language sql stable security definer set search_path=pg_catalog,public as $$
 select coalesce(s.plan_type,'trial'),
  case coalesce(s.plan_type,'trial') when 'trial' then null when 'premium' then 15 when 'pro' then 5 else 1 end,
  case coalesce(s.plan_type,'trial') when 'trial' then null when 'premium' then 5 else 1 end,
  case coalesce(s.plan_type,'trial') when 'trial' then null when 'premium' then null when 'pro' then 20 else 0 end
 from public.restaurants r left join public.subscriptions s on s.restaurant_id=r.id
 where r.id=p_restaurant_id;
$$;

-- Owners can request a paid plan only after the trial or current paid term ends.
-- The selected plan remains locked until a super-admin confirms receipt of payment.
create or replace function public.request_restaurant_plan(
  p_restaurant_id uuid,
  p_plan_type text,
  p_billing_period text
)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $$
declare
  v_owner uuid;
  v_sub public.subscriptions%rowtype;
  v_now timestamptz := now();
  v_expires timestamptz;
begin
  if auth.uid() is null then raise exception 'يجب تسجيل الدخول أولاً'; end if;
  if p_plan_type not in ('basic','pro','premium') then raise exception 'الباقة المختارة غير صالحة'; end if;
  if p_billing_period not in ('monthly','yearly') then raise exception 'مدة الاشتراك غير صالحة'; end if;

  select r.owner_id into v_owner
  from public.restaurants r where r.id = p_restaurant_id;
  if not found then raise exception 'المطعم غير موجود'; end if;
  if v_owner is distinct from auth.uid() then raise exception 'غير مخول لطلب اشتراك هذا المطعم'; end if;

  select * into v_sub
  from public.subscriptions s
  where s.restaurant_id = p_restaurant_id
  for update;
  if not found then raise exception 'لا يوجد اشتراك تجريبي مسجل لهذا المطعم'; end if;

  if v_sub.plan_type = 'trial'
     and coalesce(v_sub.trial_ends_at, v_sub.expires_at, '-infinity'::timestamptz) > v_now then
    raise exception 'يمكن اختيار الباقة بعد انتهاء الأيام السبعة التجريبية';
  end if;
  if v_sub.plan_type <> 'trial'
     and v_sub.payment_status = 'paid'
     and v_sub.status = 'active'
     and coalesce(v_sub.expires_at, '-infinity'::timestamptz) > v_now then
    raise exception 'اشتراكك المدفوع ما زال فعالاً';
  end if;

  v_expires := v_now + case when p_billing_period = 'yearly' then interval '1 year' else interval '1 month' end;
  update public.subscriptions
  set plan_type = p_plan_type,
      billing_period = p_billing_period,
      status = 'active',
      expires_at = v_expires,
      payment_status = 'pending',
      payment_method = 'cash',
      payment_note = 'طلب اشتراك ' || p_plan_type || ' (' ||
        case when p_billing_period = 'yearly' then 'سنوي' else 'شهري' end ||
        ') — بانتظار تأكيد وصول المبلغ',
      updated_at = v_now
  where restaurant_id = p_restaurant_id;

  return jsonb_build_object(
    'plan_type', p_plan_type,
    'billing_period', p_billing_period,
    'expires_at', v_expires,
    'payment_status', 'pending',
    'activated', false
  );
end;
$$;
revoke all on function public.request_restaurant_plan(uuid,text,text) from public, anon;
grant execute on function public.request_restaurant_plan(uuid,text,text) to authenticated;

