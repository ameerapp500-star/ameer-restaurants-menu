-- Per-restaurant maintenance mode and one-time staff invitations.
-- This migration is committed to the development branch only; it is not applied to the live database.

alter table public.restaurants
  add column if not exists maintenance_mode boolean not null default false;

create or replace function public.get_public_restaurant_status(p_restaurant_id uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, pg_temp
as $$
  select exists (
    select 1
    from public.restaurants r
    join public.subscriptions s on s.restaurant_id = r.id
    where r.id = p_restaurant_id
      and r.is_published is true
      and coalesce(r.maintenance_mode, false) is false
      and s.status = 'active'
      and coalesce(
        case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end,
        s.expires_at
      ) > now()
      and (s.plan_type = 'trial' or s.payment_status = 'paid')
  );
$$;

create or replace function public.get_public_restaurant_maintenance(p_slug text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, pg_temp
as $$
  select exists (
    select 1
    from public.restaurants r
    join public.subscriptions s on s.restaurant_id = r.id
    where r.slug = lower(trim(coalesce(p_slug, '')))
      and r.is_published is true
      and r.maintenance_mode is true
      and s.status = 'active'
      and coalesce(
        case when s.plan_type = 'trial' then s.trial_ends_at else s.expires_at end,
        s.expires_at
      ) > now()
      and (s.plan_type = 'trial' or s.payment_status = 'paid')
  );
$$;

create or replace function public.get_restaurant_maintenance_mode(p_restaurant_id uuid)
returns boolean
language plpgsql
stable
security definer
set search_path = pg_catalog, public, private, auth
as $$
declare v_enabled boolean;
begin
  if auth.uid() is null or not private.is_restaurant_owner_or_admin(p_restaurant_id) then
    raise exception 'غير مخول لعرض إعدادات صيانة هذا المطعم';
  end if;
  select coalesce(r.maintenance_mode, false) into v_enabled
  from public.restaurants r where r.id = p_restaurant_id;
  if not found then raise exception 'المطعم غير موجود'; end if;
  return v_enabled;
end;
$$;

create or replace function public.set_restaurant_maintenance_mode(p_restaurant_id uuid, p_enabled boolean)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, private, auth
as $$
begin
  if auth.uid() is null or not private.is_restaurant_owner_or_admin(p_restaurant_id) then
    raise exception 'غير مخول لتغيير وضع صيانة هذا المطعم';
  end if;
  update public.restaurants
    set maintenance_mode = coalesce(p_enabled, false), updated_at = now()
    where id = p_restaurant_id;
  if not found then raise exception 'المطعم غير موجود'; end if;
  return coalesce(p_enabled, false);
end;
$$;

revoke all on function public.get_public_restaurant_maintenance(text) from public;
grant execute on function public.get_public_restaurant_maintenance(text) to anon, authenticated;
revoke all on function public.get_restaurant_maintenance_mode(uuid) from public, anon;
grant execute on function public.get_restaurant_maintenance_mode(uuid) to authenticated;
revoke all on function public.set_restaurant_maintenance_mode(uuid, boolean) from public, anon;
grant execute on function public.set_restaurant_maintenance_mode(uuid, boolean) to authenticated;

drop policy if exists restaurant_staff_signup_requests_deny_direct_access on public.restaurant_staff_signup_requests;
create policy restaurant_staff_signup_requests_deny_direct_access
  on public.restaurant_staff_signup_requests
  for all to anon, authenticated
  using (false)
  with check (false);

create table if not exists public.restaurant_staff_invites (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  token_hash text not null unique,
  role text not null check (role in ('manager','order_manager','menu_editor')),
  branch_id uuid references public.restaurant_branches(id) on delete cascade,
  created_by uuid not null references auth.users(id) on delete cascade,
  expires_at timestamptz not null default (now() + interval '48 hours'),
  used_by uuid references auth.users(id) on delete set null,
  used_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz not null default now()
);

create index if not exists restaurant_staff_invites_restaurant_expiry_idx
  on public.restaurant_staff_invites(restaurant_id, expires_at desc);
create index if not exists restaurant_staff_invites_active_token_idx
  on public.restaurant_staff_invites(token_hash)
  where used_at is null and revoked_at is null;

alter table public.restaurant_staff_invites enable row level security;
revoke all on public.restaurant_staff_invites from anon, authenticated;

create or replace function public.create_restaurant_staff_invite(
  p_restaurant_id uuid,
  p_role text,
  p_branch_id uuid default null
)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public, private, auth, extensions
as $$
declare
  v_token text;
  v_limit integer;
  v_count integer;
begin
  if auth.uid() is null or not private.is_restaurant_owner_or_admin(p_restaurant_id) then
    raise exception 'إنشاء دعوات الموظفين متاح لصاحب المطعم والإدارة العليا فقط';
  end if;
  if p_role not in ('manager','order_manager','menu_editor') then
    raise exception 'صلاحية الموظف غير صحيحة';
  end if;
  if p_branch_id is not null and not exists (
    select 1 from public.restaurant_branches
    where id = p_branch_id and restaurant_id = p_restaurant_id and is_active
  ) then
    raise exception 'الفرع المحدد غير صالح أو غير فعال';
  end if;

  select max_staff into v_limit
  from private.restaurant_plan_resource_limits(p_restaurant_id);
  select count(*) into v_count
  from public.restaurant_staff
  where restaurant_id = p_restaurant_id and is_active;
  if v_limit is not null and v_count >= v_limit then
    raise exception 'وصلت حد الموظفين في باقتك: الحد %', v_limit;
  end if;

  v_token := encode(extensions.gen_random_bytes(32), 'hex');
  insert into public.restaurant_staff_invites(
    restaurant_id, token_hash, role, branch_id, created_by, expires_at
  ) values (
    p_restaurant_id,
    encode(extensions.digest(v_token, 'sha256'), 'hex'),
    p_role,
    p_branch_id,
    auth.uid(),
    now() + interval '48 hours'
  );
  return v_token;
end;
$$;

create or replace function public.accept_restaurant_staff_invite(p_token text)
returns text
language plpgsql
security definer
set search_path = pg_catalog, public, private, auth, extensions
as $$
declare
  v_user_id uuid;
  v_email text;
  v_confirmed_at timestamptz;
  v_invite public.restaurant_staff_invites%rowtype;
  v_owner_id uuid;
  v_slug text;
  v_limit integer;
  v_count integer;
begin
  v_user_id := auth.uid();
  if v_user_id is null then raise exception 'سجل الدخول أولاً لإكمال دعوة الموظف'; end if;
  if p_token is null or length(p_token) <> 64 or p_token !~ '^[0-9a-f]{64}$' then
    raise exception 'رابط الدعوة غير صالح';
  end if;

  select email, email_confirmed_at into v_email, v_confirmed_at
  from auth.users where id = v_user_id;
  if v_confirmed_at is null then
    raise exception 'أكد بريدك الإلكتروني أولاً، ثم افتح رابط الدعوة مجدداً';
  end if;

  select * into v_invite
  from public.restaurant_staff_invites
  where token_hash = encode(extensions.digest(p_token, 'sha256'), 'hex')
  for update;
  if not found then raise exception 'الدعوة غير موجودة أو غير صالحة'; end if;

  if v_invite.used_at is not null then
    if v_invite.used_by = v_user_id then
      select slug into v_slug from public.restaurants where id = v_invite.restaurant_id;
      if exists(select 1 from public.restaurant_staff where restaurant_id=v_invite.restaurant_id and user_id=v_user_id and is_active) then
        return v_slug;
      end if;
    end if;
    raise exception 'تم استخدام رابط الدعوة مسبقاً';
  end if;
  if v_invite.revoked_at is not null then raise exception 'تم إلغاء هذه الدعوة'; end if;
  if v_invite.expires_at <= now() then raise exception 'انتهت صلاحية الدعوة؛ اطلب رابطاً جديداً'; end if;

  select owner_id, slug into v_owner_id, v_slug
  from public.restaurants where id = v_invite.restaurant_id;
  if not found then raise exception 'المطعم المرتبط بالدعوة لم يعد موجوداً'; end if;
  if v_owner_id = v_user_id then raise exception 'حساب المالك لا يمكن إضافته كموظف'; end if;

  if v_invite.branch_id is not null and not exists (
    select 1 from public.restaurant_branches
    where id=v_invite.branch_id and restaurant_id=v_invite.restaurant_id and is_active
  ) then raise exception 'الفرع المرتبط بالدعوة لم يعد فعالاً'; end if;

  select max_staff into v_limit
  from private.restaurant_plan_resource_limits(v_invite.restaurant_id);
  select count(*) into v_count
  from public.restaurant_staff
  where restaurant_id=v_invite.restaurant_id and is_active and user_id<>v_user_id;
  if v_limit is not null and v_count >= v_limit then
    raise exception 'وصل المطعم إلى الحد المسموح للموظفين في باقته';
  end if;

  insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active)
  values(v_invite.restaurant_id,v_user_id,v_invite.branch_id,v_invite.role,true)
  on conflict(restaurant_id,user_id) do update
    set branch_id=excluded.branch_id, role=excluded.role, is_active=true, updated_at=now();

  update public.restaurant_staff_invites
    set used_by=v_user_id, used_at=now()
    where id=v_invite.id and used_at is null and revoked_at is null;
  return v_slug;
end;
$$;

revoke all on function public.create_restaurant_staff_invite(uuid, text, uuid) from public, anon;
grant execute on function public.create_restaurant_staff_invite(uuid, text, uuid) to authenticated;
revoke all on function public.accept_restaurant_staff_invite(text) from public, anon;
grant execute on function public.accept_restaurant_staff_invite(text) to authenticated;


-- Keep the legacy owner-approval path consistent with unlimited trial staff limits.
create or replace function public.review_restaurant_staff_signup_request(
  p_request_id uuid,
  p_decision text,
  p_role text default null,
  p_branch_id uuid default null
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, private, auth
as $$
declare
  v_req public.restaurant_staff_signup_requests%rowtype;
  v_owner uuid;
  v_count integer;
  v_limit integer;
  v_email_confirmed_at timestamptz;
begin
  select * into v_req
  from public.restaurant_staff_signup_requests
  where id = p_request_id
  for update;
  if not found then raise exception 'طلب الموظف غير موجود'; end if;

  select owner_id into v_owner from public.restaurants where id = v_req.restaurant_id;
  if v_owner is distinct from auth.uid() and not public.is_super_admin() then
    raise exception 'غير مخول لمراجعة طلب الموظف';
  end if;
  if v_req.status <> 'pending' then raise exception 'تمت مراجعة هذا الطلب مسبقاً'; end if;

  if p_decision = 'reject' then
    update public.restaurant_staff_signup_requests
      set status='rejected', reviewed_by=auth.uid(), reviewed_at=now(), updated_at=now()
      where id=p_request_id;
    return;
  end if;
  if p_decision <> 'approve' then raise exception 'قرار المراجعة غير صالح'; end if;
  if p_role not in ('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة'; end if;
  if v_req.user_id = v_owner then raise exception 'لا يمكن إضافة المالك كموظف'; end if;

  select email_confirmed_at into v_email_confirmed_at
  from auth.users where id=v_req.user_id;
  if v_email_confirmed_at is null then
    raise exception 'يجب على الموظف تأكيد البريد الإلكتروني قبل الموافقة على طلب الانضمام';
  end if;
  if p_branch_id is not null and not exists (
    select 1 from public.restaurant_branches
    where id=p_branch_id and restaurant_id=v_req.restaurant_id and is_active
  ) then raise exception 'الفرع المحدد غير صالح'; end if;

  select max_staff into v_limit
  from private.restaurant_plan_resource_limits(v_req.restaurant_id);
  select count(*) into v_count
  from public.restaurant_staff
  where restaurant_id=v_req.restaurant_id and is_active and user_id<>v_req.user_id;
  if v_limit is not null and v_count >= v_limit then
    raise exception 'وصلت حد الموظفين في باقتك: الحد %',v_limit;
  end if;

  insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active)
  values(v_req.restaurant_id,v_req.user_id,p_branch_id,p_role,true)
  on conflict(restaurant_id,user_id) do update
    set branch_id=excluded.branch_id,role=excluded.role,is_active=true,updated_at=now();

  update public.restaurant_staff_signup_requests
    set status='approved',role=p_role,branch_id=p_branch_id,
        reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now()
    where id=p_request_id;
end;
$$;

-- Lightweight database-side throttling for anonymous customer submissions.
-- It is per restaurant and client IP, uses only Postgres, and does not require a paid service.
create table if not exists private.public_submission_rate_limits (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  action text not null check (action in ('order','review')),
  ip_hash text not null,
  window_start timestamptz not null,
  hits integer not null default 0 check (hits >= 0),
  primary key (restaurant_id, action, ip_hash, window_start)
);
alter table private.public_submission_rate_limits enable row level security;
revoke all on private.public_submission_rate_limits from anon, authenticated;

create or replace function private.enforce_public_submission_rate_limit()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, private, auth, extensions
as $$
declare
  v_headers jsonb := '{}'::jsonb;
  v_ip text;
  v_hash text;
  v_action text;
  v_window timestamptz;
  v_limit integer;
  v_hits integer;
begin
  if coalesce(auth.role(), '') not in ('anon','authenticated') then
    return new;
  end if;

  begin
    v_headers := coalesce(nullif(current_setting('request.headers', true), '')::jsonb, '{}'::jsonb);
  exception when others then
    v_headers := '{}'::jsonb;
  end;

  v_ip := coalesce(
    nullif(v_headers->>'cf-connecting-ip',''),
    nullif(split_part(coalesce(v_headers->>'x-forwarded-for',''), ',', 1),''),
    nullif(v_headers->>'x-real-ip','')
  );
  -- If the gateway does not provide a trustworthy client IP, do not impose a
  -- shared fallback bucket that could block every customer of this restaurant.
  if v_ip is null or new.restaurant_id is null then
    return new;
  end if;

  if tg_table_name = 'restaurant_orders' then
    v_action := 'order';
    v_window := date_trunc('minute', clock_timestamp());
    v_limit := 8;
  elsif tg_table_name = 'restaurant_reviews' then
    v_action := 'review';
    v_window := date_trunc('hour', clock_timestamp())
      + floor(extract(minute from clock_timestamp()) / 10)::integer * interval '10 minutes';
    v_limit := 3;
  else
    return new;
  end if;

  v_hash := encode(extensions.digest(v_ip, 'sha256'), 'hex');
  insert into private.public_submission_rate_limits(restaurant_id,action,ip_hash,window_start,hits)
  values(new.restaurant_id,v_action,v_hash,v_window,1)
  on conflict(restaurant_id,action,ip_hash,window_start)
  do update set hits = private.public_submission_rate_limits.hits + 1
  returning hits into v_hits;

  if v_hits > v_limit then
    raise exception using
      errcode = 'P0001',
      message = case when v_action='order'
        then 'تم تجاوز عدد الطلبات المسموح خلال دقيقة. حاول بعد قليل.'
        else 'تم تجاوز عدد التقييمات المسموح خلال فترة قصيرة. حاول لاحقاً.'
      end;
  end if;

  -- Opportunistic cleanup keeps this small without requiring pg_cron or a paid worker.
  if random() < 0.02 then
    delete from private.public_submission_rate_limits
    where window_start < now() - interval '2 days';
  end if;
  return new;
end;
$$;

drop trigger if exists restaurant_orders_public_rate_limit on public.restaurant_orders;
create trigger restaurant_orders_public_rate_limit
  before insert on public.restaurant_orders
  for each row execute function private.enforce_public_submission_rate_limit();

revoke all on function private.enforce_public_submission_rate_limit() from public, anon, authenticated;

drop trigger if exists restaurant_reviews_public_rate_limit on public.restaurant_reviews;
create trigger restaurant_reviews_public_rate_limit
  before insert on public.restaurant_reviews
  for each row execute function private.enforce_public_submission_rate_limit();

comment on column public.restaurants.maintenance_mode is
  'When true, public storefront access and order creation are disabled while owner preview remains available.';
comment on table public.restaurant_staff_invites is
  'One-time, 48-hour staff invitations. Raw invitation tokens are never stored.';
