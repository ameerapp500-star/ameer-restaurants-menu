begin;

-- Keep owner order pushes on the production Cloudflare Pages URL and use the restaurant name as title.
create or replace function public.web_push_on_new_order()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_slug text;
  restaurant_name text;
begin
  select slug,name into restaurant_slug,restaurant_name
  from public.restaurants
  where id=new.restaurant_id;

  perform public.dispatch_ameer_web_push(
    'owner',
    new.restaurant_id,
    jsonb_build_object(
      'title',coalesce(restaurant_name,'مطعمك'),
      'body','طلب جديد من '||coalesce(new.customer_name,'زبون')||' بقيمة '||coalesce(new.total::text,'0'),
      'url','https://ameer-restaurants-menu-test.pages.dev/admin.html?r='||coalesce(restaurant_slug,''),
      'tag','ameer-order-'||new.id
    )
  );
  return new;
end;
$$;

-- Correct superadmin push destinations to the active Cloudflare Pages site.
create or replace function public.web_push_on_new_application()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
begin
  if new.status='pending' then
    perform public.dispatch_ameer_web_push(
      'superadmin',
      null,
      jsonb_build_object(
        'title','طلب انضمام مطعم جديد',
        'body',coalesce(new.business_name,'مطعم جديد')||' · '||coalesce(new.requested_slug,''),
        'url','https://ameer-restaurants-menu-test.pages.dev/superadmin.html#applications',
        'tag','ameer-application-'||new.id
      )
    );
  end if;
  return new;
end;
$$;

create or replace function public.web_push_on_subscription_change()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_name text;
begin
  if new.plan_type<>'trial' and new.status='active' and new.payment_status<>'paid' then
    select name into restaurant_name from public.restaurants where id=new.restaurant_id;
    perform public.dispatch_ameer_web_push(
      'superadmin',
      null,
      jsonb_build_object(
        'title','اشتراك بانتظار تأكيد الدفع',
        'body',coalesce(restaurant_name,'مطعم')||' · يحتاج مراجعة الدفع',
        'url','https://ameer-restaurants-menu-test.pages.dev/superadmin.html#restaurants',
        'tag','ameer-payment-'||new.id
      )
    );
  end if;
  return new;
end;
$$;

-- Notify the restaurant owner about customer activity even when their dashboard is closed.
create or replace function public.web_push_on_new_review()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_slug text;
  restaurant_name text;
begin
  select slug,name into restaurant_slug,restaurant_name
  from public.restaurants where id=new.restaurant_id;

  perform public.dispatch_ameer_web_push(
    'owner',
    new.restaurant_id,
    jsonb_build_object(
      'title',coalesce(restaurant_name,'مطعمك'),
      'body','تقييم جديد من الزبائن: '||coalesce(new.rating::text,'—')||' من 5',
      'url','https://ameer-restaurants-menu-test.pages.dev/admin.html?r='||coalesce(restaurant_slug,''),
      'tag','ameer-review-'||new.id
    )
  );
  return new;
end;
$$;

drop trigger if exists web_push_new_review on public.restaurant_reviews;
create trigger web_push_new_review
after insert on public.restaurant_reviews
for each row execute function public.web_push_on_new_review();

create or replace function public.web_push_on_new_site_issue()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_slug text;
  restaurant_name text;
begin
  if new.status='open' then
    select slug,name into restaurant_slug,restaurant_name
    from public.restaurants where id=new.restaurant_id;

    perform public.dispatch_ameer_web_push(
      'owner',
      new.restaurant_id,
      jsonb_build_object(
        'title',coalesce(restaurant_name,'مطعمك'),
        'body','بلاغ جديد من أحد الزبائن: '||left(coalesce(new.message,new.issue_type,'يحتاج مراجعة'),100),
        'url','https://ameer-restaurants-menu-test.pages.dev/admin.html?r='||coalesce(restaurant_slug,''),
        'tag','ameer-issue-'||new.id
      )
    );
  end if;
  return new;
end;
$$;

drop trigger if exists web_push_new_site_issue on public.site_issues;
create trigger web_push_new_site_issue
after insert on public.site_issues
for each row execute function public.web_push_on_new_site_issue();

create or replace function public.web_push_on_staff_signup_request()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_slug text;
  restaurant_name text;
begin
  if new.status='pending' then
    select slug,name into restaurant_slug,restaurant_name
    from public.restaurants where id=new.restaurant_id;

    perform public.dispatch_ameer_web_push(
      'owner',
      new.restaurant_id,
      jsonb_build_object(
        'title',coalesce(restaurant_name,'مطعمك'),
        'body','طلب انضمام موظف جديد: '||coalesce(new.email,'موظف جديد'),
        'url','https://ameer-restaurants-menu-test.pages.dev/admin.html?r='||coalesce(restaurant_slug,''),
        'tag','ameer-staff-request-'||new.id
      )
    );
  end if;
  return new;
end;
$$;

drop trigger if exists web_push_new_staff_signup_request on public.restaurant_staff_signup_requests;
create trigger web_push_new_staff_signup_request
after insert on public.restaurant_staff_signup_requests
for each row execute function public.web_push_on_staff_signup_request();

revoke all on function public.web_push_on_new_review() from public,anon,authenticated;
revoke all on function public.web_push_on_new_site_issue() from public,anon,authenticated;
revoke all on function public.web_push_on_staff_signup_request() from public,anon,authenticated;

commit;