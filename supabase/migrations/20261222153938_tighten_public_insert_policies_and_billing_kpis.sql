begin;

alter table public.restaurant_applications
  add column if not exists contact_email text not null default '';
update public.restaurant_applications a
set contact_email=coalesce(u.email,'')
from auth.users u where u.id=a.user_id and a.contact_email='';
alter table public.restaurant_applications
  drop constraint if exists restaurant_applications_contact_email_check;
alter table public.restaurant_applications
  add constraint restaurant_applications_contact_email_check
  check(length(trim(contact_email)) between 5 and 254);
drop policy if exists restaurant_applications_own_insert on public.restaurant_applications;
create policy restaurant_applications_own_insert on public.restaurant_applications for insert to authenticated
with check(user_id=(select auth.uid()) and contact_email=(select auth.jwt()->>'email')
  and status='pending' and reviewed_by is null and reviewed_at is null);

drop policy if exists restaurant_reviews_public_insert on public.restaurant_reviews;
create policy restaurant_reviews_public_insert on public.restaurant_reviews for insert to anon
with check(rating between 1 and 5 and coalesce(is_approved,false)=false
  and length(trim(coalesce(customer_name,''))) between 1 and 120
  and length(coalesce(customer_phone,''))<=40
  and length(trim(coalesce(comment,''))) between 1 and 2000
  and public.get_public_restaurant_status(restaurant_id));
drop policy if exists restaurant_reviews_public_select on public.restaurant_reviews;
create policy restaurant_reviews_public_select on public.restaurant_reviews for select to anon
using(is_approved=true);

drop policy if exists site_issues_public_insert on public.site_issues;
create policy site_issues_public_insert on public.site_issues for insert to anon
with check(status='open' and length(trim(coalesce(message,''))) between 1 and 1000
  and length(coalesce(source,''))<=20 and length(coalesce(issue_type,''))<=50
  and length(coalesce(page_url,''))<=500 and length(coalesce(device_info,''))<=300
  and public.get_public_restaurant_status(restaurant_id));

drop policy if exists restaurant_stats_superadmin_manage on public.restaurant_stats;
create policy restaurant_stats_superadmin_insert on public.restaurant_stats for insert to authenticated
with check(public.is_super_admin());
create policy restaurant_stats_superadmin_update on public.restaurant_stats for update to authenticated
using(public.is_super_admin()) with check(public.is_super_admin());
create policy restaurant_stats_superadmin_delete on public.restaurant_stats for delete to authenticated
using(public.is_super_admin());

drop policy if exists subscriptions_superadmin_manage on public.subscriptions;
create policy subscriptions_superadmin_insert on public.subscriptions for insert to authenticated
with check(public.is_super_admin());
create policy subscriptions_superadmin_update on public.subscriptions for update to authenticated
using(public.is_super_admin()) with check(public.is_super_admin());
create policy subscriptions_superadmin_delete on public.subscriptions for delete to authenticated
using(public.is_super_admin());

create or replace function public.get_super_admin_kpis()
returns table(total_restaurants bigint,active_subscriptions bigint,expiring_soon bigint,total_visits bigint)
language plpgsql stable security definer
set search_path=public,pg_temp
as $function$
begin
  if not public.is_super_admin() then raise exception 'Not authorized to read platform KPIs.'; end if;
  return query
  select (select count(*)::bigint from public.restaurants),
    (select count(*)::bigint from public.subscriptions s
      where s.status='active'
      and coalesce(case when s.plan_type='trial' then s.trial_ends_at else s.expires_at end,s.expires_at)>now()
      and (s.plan_type='trial' or s.payment_status='paid')),
    (select count(*)::bigint from public.subscriptions s
      where s.status='active'
      and coalesce(case when s.plan_type='trial' then s.trial_ends_at else s.expires_at end,s.expires_at)>now()
      and coalesce(case when s.plan_type='trial' then s.trial_ends_at else s.expires_at end,s.expires_at)<=now()+interval '7 days'
      and (s.plan_type='trial' or s.payment_status='paid')),
    coalesce((select sum(st.visits_count)::bigint from public.restaurant_stats st),0::bigint);
end;
$function$;

commit;
