begin;
create index if not exists restaurant_applications_reviewed_by_idx on public.restaurant_applications(reviewed_by);
drop policy if exists restaurant_applications_own_insert on public.restaurant_applications;
create policy restaurant_applications_own_insert on public.restaurant_applications for insert to authenticated
with check(user_id=(select auth.uid()) and contact_email=((select auth.jwt())->>'email')
and status='pending' and reviewed_by is null and reviewed_at is null);
commit;
