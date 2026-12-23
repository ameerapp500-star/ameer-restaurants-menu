-- Restore the applied monthly analytics schema migration for clean installs.
create table if not exists public.restaurant_monthly_analytics (
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  month_start date not null,
  visits_count bigint not null default 0 check (visits_count >= 0),
  menu_views_count bigint not null default 0 check (menu_views_count >= 0),
  updated_at timestamptz not null default now(),
  primary key (restaurant_id, month_start)
);

alter table public.restaurant_monthly_analytics enable row level security;

drop policy if exists "super admins read monthly analytics" on public.restaurant_monthly_analytics;
create policy "super admins read monthly analytics"
  on public.restaurant_monthly_analytics
  for select
  to authenticated
  using (public.is_super_admin());

revoke all on public.restaurant_monthly_analytics from anon, authenticated;
