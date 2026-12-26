begin;

-- Update server-calculated amounts for new and incomplete restaurant applications.
-- Existing application and subscription records are intentionally untouched.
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
    when 'basic' then case p_billing_period when 'yearly' then 350000 else 35000 end
    when 'pro' then case p_billing_period when 'yearly' then 500000 else 50000 end
    when 'premium' then case p_billing_period when 'yearly' then 750000 else 75000 end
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
    when 'basic' then case p_billing_period when 'yearly' then 350000 else 35000 end
    when 'pro' then case p_billing_period when 'yearly' then 500000 else 50000 end
    when 'premium' then case p_billing_period when 'yearly' then 750000 else 75000 end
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

revoke all on function public.submit_restaurant_application(text,text,text,text,text,text,text,text) from public,anon;
grant execute on function public.submit_restaurant_application(text,text,text,text,text,text,text,text) to authenticated;
revoke all on function public.complete_pending_restaurant_application(uuid,text,text) from public,anon;
grant execute on function public.complete_pending_restaurant_application(uuid,text,text) to authenticated;

commit;
