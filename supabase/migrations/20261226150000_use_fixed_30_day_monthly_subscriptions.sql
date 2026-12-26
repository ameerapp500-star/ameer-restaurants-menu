begin;

-- Make every monthly paid subscription exactly 30 days.
-- Yearly subscriptions retain their existing calendar-year duration.
-- Existing subscription rows are intentionally not modified.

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
    v_expires:=v_now+case when v_app.billing_period='yearly' then interval '1 year' else interval '30 days' end;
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

create or replace function public.confirm_restaurant_subscription_request_payment(p_request_id uuid)
returns timestamptz
language plpgsql
security definer
set search_path=pg_catalog,public,private
as $function$
declare
  v_req public.restaurant_subscription_requests%rowtype;
  v_sub public.subscriptions%rowtype;
  v_start timestamptz:=now();
  v_end timestamptz;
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
  v_end:=v_start+case when v_req.billing_period='yearly' then interval '1 year' else interval '30 days' end;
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

revoke all on function public.approve_restaurant_application(uuid) from public, anon;
grant execute on function public.approve_restaurant_application(uuid) to authenticated;
revoke all on function public.confirm_restaurant_subscription_request_payment(uuid) from public, anon;
grant execute on function public.confirm_restaurant_subscription_request_payment(uuid) to authenticated;

commit;
