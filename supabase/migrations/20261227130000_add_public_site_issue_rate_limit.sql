-- Extend the existing public submission limiter to customer site reports.
-- The current order/review limiter remains intact; only site_issues gains a new bucket.
create table if not exists private.public_submission_rate_limits (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  action text not null,
  ip_hash text not null,
  window_start timestamptz not null,
  hits integer not null default 0,
  constraint public_submission_rate_limits_pkey primary key (restaurant_id, action, ip_hash, window_start),
  constraint public_submission_rate_limits_action_check check (action in ('order', 'review', 'issue')),
  constraint public_submission_rate_limits_hits_check check (hits >= 0)
);

alter table private.public_submission_rate_limits
  drop constraint if exists public_submission_rate_limits_action_check;
alter table private.public_submission_rate_limits
  add constraint public_submission_rate_limits_action_check
  check (action in ('order', 'review', 'issue'));

revoke all on table private.public_submission_rate_limits from public, anon, authenticated;

create or replace function private.enforce_public_submission_rate_limit()
returns trigger
language plpgsql
security definer
set search_path = 'pg_catalog', 'public', 'private', 'auth', 'extensions'
as $function$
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

  -- Reports must have the gateway-provided client IP. Never fall back to a
  -- client-controlled header or a shared bucket for site_issues.
  if tg_table_name = 'site_issues'
     and nullif(v_headers->>'cf-connecting-ip','') is null then
    raise exception using
      errcode = 'P0001',
      message = 'تعذر التحقق من اتصالك لإرسال البلاغ. حاول مرة أخرى.';
  end if;

  -- Preserve the existing order/review behavior if no IP is available.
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
  elsif tg_table_name = 'site_issues' then
    v_action := 'issue';
    v_window := date_trunc('hour', clock_timestamp())
      + floor(extract(minute from clock_timestamp()) / 10)::integer * interval '10 minutes';
    v_limit := 3;
  else
    return new;
  end if;

  v_hash := encode(extensions.digest(v_ip, 'sha256'), 'hex');
  insert into private.public_submission_rate_limits(restaurant_id, action, ip_hash, window_start, hits)
  values (new.restaurant_id, v_action, v_hash, v_window, 1)
  on conflict (restaurant_id, action, ip_hash, window_start)
  do update set hits = private.public_submission_rate_limits.hits + 1
  returning hits into v_hits;

  if v_hits > v_limit then
    raise exception using
      errcode = 'P0001',
      message = case
        when v_action = 'order' then 'تم تجاوز عدد الطلبات المسموح خلال دقيقة. حاول بعد قليل.'
        when v_action = 'review' then 'تم تجاوز عدد التقييمات المسموح خلال فترة قصيرة. حاول لاحقاً.'
        else 'تم تجاوز عدد البلاغات المسموح خلال فترة قصيرة. حاول لاحقاً.'
      end;
  end if;

  if random() < 0.02 then
    delete from private.public_submission_rate_limits
    where window_start < now() - interval '2 days';
  end if;
  return new;
end;
$function$;

revoke all on function private.enforce_public_submission_rate_limit() from public, anon, authenticated;

drop trigger if exists site_issues_public_rate_limit on public.site_issues;
create trigger site_issues_public_rate_limit
before insert on public.site_issues
for each row execute function private.enforce_public_submission_rate_limit();
