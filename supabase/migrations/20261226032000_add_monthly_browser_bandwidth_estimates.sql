create schema if not exists private;

create table if not exists private.restaurant_monthly_bandwidth_estimates (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  month_start date not null,
  estimated_transfer_bytes bigint not null default 0 check (estimated_transfer_bytes >= 0),
  visitor_days_count bigint not null default 0 check (visitor_days_count >= 0),
  updated_at timestamptz not null default now(),
  primary key (restaurant_id, month_start)
);

create table if not exists private.public_bandwidth_estimate_dedup (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  visitor_id uuid not null,
  visit_date date not null,
  created_at timestamptz not null default now(),
  primary key (restaurant_id, visitor_id, visit_date)
);

revoke all on table private.restaurant_monthly_bandwidth_estimates from public, anon, authenticated, service_role;
revoke all on table private.public_bandwidth_estimate_dedup from public, anon, authenticated, service_role;

create or replace function public.record_public_bandwidth_estimate(
  p_restaurant_id uuid,
  p_visitor_id uuid,
  p_estimated_bytes bigint
)
returns boolean
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_day date := (now() at time zone 'Asia/Baghdad')::date;
  v_month date := date_trunc('month', now() at time zone 'Asia/Baghdad')::date;
  v_inserted boolean;
begin
  if p_restaurant_id is null
     or p_visitor_id is null
     or p_estimated_bytes is null
     or p_estimated_bytes < 1
     or p_estimated_bytes > 52428800 then
    return false;
  end if;

  if not coalesce(public.get_public_restaurant_status(p_restaurant_id), false) then
    return false;
  end if;

  insert into private.public_bandwidth_estimate_dedup (restaurant_id, visitor_id, visit_date)
  values (p_restaurant_id, p_visitor_id, v_day)
  on conflict do nothing
  returning true into v_inserted;

  if not coalesce(v_inserted, false) then
    return false;
  end if;

  insert into private.restaurant_monthly_bandwidth_estimates
    (restaurant_id, month_start, estimated_transfer_bytes, visitor_days_count, updated_at)
  values
    (p_restaurant_id, v_month, p_estimated_bytes, 1, now())
  on conflict (restaurant_id, month_start) do update
    set estimated_transfer_bytes = least(
          9223372036854775807::numeric,
          private.restaurant_monthly_bandwidth_estimates.estimated_transfer_bytes::numeric + excluded.estimated_transfer_bytes::numeric
        )::bigint,
        visitor_days_count = least(
          9223372036854775807::numeric,
          private.restaurant_monthly_bandwidth_estimates.visitor_days_count::numeric + 1
        )::bigint,
        updated_at = now();

  return true;
end;
$function$;

revoke all on function public.record_public_bandwidth_estimate(uuid, uuid, bigint) from public;
grant execute on function public.record_public_bandwidth_estimate(uuid, uuid, bigint) to anon, authenticated;

create or replace function public.get_super_admin_monthly_bandwidth(
  p_month date default date_trunc('month', now())::date
)
returns table (restaurant_id uuid, estimated_transfer_bytes bigint, visitor_days_count bigint)
language plpgsql
security definer
set search_path = ''
as $function$
begin
  if not public.is_super_admin() then
    raise exception 'not authorized';
  end if;

  return query
    select b.restaurant_id, b.estimated_transfer_bytes, b.visitor_days_count
    from private.restaurant_monthly_bandwidth_estimates b
    where b.month_start = date_trunc('month', p_month)::date
    order by b.restaurant_id;
end;
$function$;

revoke all on function public.get_super_admin_monthly_bandwidth(date) from public, anon;
grant execute on function public.get_super_admin_monthly_bandwidth(date) to authenticated;
