begin;
drop index if exists public.restaurant_applications_active_slug_key;
create unique index if not exists restaurant_applications_pending_slug_key
on public.restaurant_applications(requested_slug) where status='pending';
commit;
