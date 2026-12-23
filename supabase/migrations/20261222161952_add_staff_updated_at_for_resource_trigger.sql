alter table public.restaurant_staff add column if not exists updated_at timestamptz not null default now();
