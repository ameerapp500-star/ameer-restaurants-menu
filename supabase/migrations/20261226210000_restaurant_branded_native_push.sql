begin;

-- Resolve the restaurant's current logo from its saved menu data and attach it
-- to every owner-facing Web Push event. No restaurant rows are modified.
create or replace function public.web_push_on_new_order()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_slug text;
  restaurant_name text;
  restaurant_logo text;
begin
  select r.slug, r.name, nullif(btrim(m.data #>> '{restaurant,logoImage}'), '')
    into restaurant_slug, restaurant_name, restaurant_logo
  from public.restaurants r
  left join public.restaurant_menus m on m.restaurant_id = r.id
  where r.id = new.restaurant_id;

  perform public.dispatch_ameer_web_push(
    'owner',
    new.restaurant_id,
    jsonb_build_object(
      'title', coalesce(restaurant_name, 'مطعمك'),
      'body', 'طلب جديد من ' || coalesce(new.customer_name, 'زبون') || ' بقيمة ' || coalesce(new.total::text, '0'),
      'icon', restaurant_logo,
      'url', 'https://ameer-restaurants-menu-test.pages.dev/admin.html?r=' || coalesce(restaurant_slug, ''),
      'tag', 'ameer-order-' || new.id
    )
  );
  return new;
end;
$$;

create or replace function public.web_push_on_new_review()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_slug text;
  restaurant_name text;
  restaurant_logo text;
begin
  select r.slug, r.name, nullif(btrim(m.data #>> '{restaurant,logoImage}'), '')
    into restaurant_slug, restaurant_name, restaurant_logo
  from public.restaurants r
  left join public.restaurant_menus m on m.restaurant_id = r.id
  where r.id = new.restaurant_id;

  perform public.dispatch_ameer_web_push(
    'owner',
    new.restaurant_id,
    jsonb_build_object(
      'title', coalesce(restaurant_name, 'مطعمك'),
      'body', 'تقييم جديد من الزبائن: ' || coalesce(new.rating::text, '—') || ' من 5',
      'icon', restaurant_logo,
      'url', 'https://ameer-restaurants-menu-test.pages.dev/admin.html?r=' || coalesce(restaurant_slug, ''),
      'tag', 'ameer-review-' || new.id
    )
  );
  return new;
end;
$$;

create or replace function public.web_push_on_new_site_issue()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_slug text;
  restaurant_name text;
  restaurant_logo text;
begin
  if new.status = 'open' then
    select r.slug, r.name, nullif(btrim(m.data #>> '{restaurant,logoImage}'), '')
      into restaurant_slug, restaurant_name, restaurant_logo
    from public.restaurants r
    left join public.restaurant_menus m on m.restaurant_id = r.id
    where r.id = new.restaurant_id;

    perform public.dispatch_ameer_web_push(
      'owner',
      new.restaurant_id,
      jsonb_build_object(
        'title', coalesce(restaurant_name, 'مطعمك'),
        'body', 'بلاغ جديد من أحد الزبائن: ' || left(coalesce(new.message, new.issue_type, 'يحتاج مراجعة'), 100),
        'icon', restaurant_logo,
        'url', 'https://ameer-restaurants-menu-test.pages.dev/admin.html?r=' || coalesce(restaurant_slug, ''),
        'tag', 'ameer-issue-' || new.id
      )
    );
  end if;
  return new;
end;
$$;

create or replace function public.web_push_on_staff_signup_request()
returns trigger
language plpgsql
security definer
set search_path=public,pg_temp
as $$
declare
  restaurant_slug text;
  restaurant_name text;
  restaurant_logo text;
begin
  if new.status = 'pending' then
    select r.slug, r.name, nullif(btrim(m.data #>> '{restaurant,logoImage}'), '')
      into restaurant_slug, restaurant_name, restaurant_logo
    from public.restaurants r
    left join public.restaurant_menus m on m.restaurant_id = r.id
    where r.id = new.restaurant_id;

    perform public.dispatch_ameer_web_push(
      'owner',
      new.restaurant_id,
      jsonb_build_object(
        'title', coalesce(restaurant_name, 'مطعمك'),
        'body', 'طلب انضمام موظف جديد: ' || coalesce(new.email, 'موظف جديد'),
        'icon', restaurant_logo,
        'url', 'https://ameer-restaurants-menu-test.pages.dev/admin.html?r=' || coalesce(restaurant_slug, ''),
        'tag', 'ameer-staff-request-' || new.id
      )
    );
  end if;
  return new;
end;
$$;

revoke all on function public.web_push_on_new_review() from public,anon,authenticated;
revoke all on function public.web_push_on_new_site_issue() from public,anon,authenticated;
revoke all on function public.web_push_on_staff_signup_request() from public,anon,authenticated;

commit;
