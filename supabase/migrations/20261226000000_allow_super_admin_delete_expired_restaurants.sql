-- Allow the service-role-only super-admin deletion RPC to bypass
-- subscription write guards for its own cascading deletes. Ordinary writes
-- remain subject to the active-subscription guard.
create or replace function private.enforce_active_subscription_for_restaurant_write()
returns trigger
language plpgsql
security definer
set search_path = ''
as $function$
declare
  v_old_restaurant_id uuid;
  v_new_restaurant_id uuid;
begin
  if pg_catalog.current_setting('ameer.super_admin_restaurant_delete', true) = 'on'
     and current_user = 'postgres' then
    if tg_op = 'DELETE' then return old; end if;
    return new;
  end if;

  if public.is_super_admin() then
    if tg_op = 'DELETE' then return old; end if;
    return new;
  end if;

  if tg_table_name = 'restaurants' then
    if tg_op <> 'INSERT' then v_old_restaurant_id := (pg_catalog.to_jsonb(old)->>'id')::uuid; end if;
    if tg_op <> 'DELETE' then v_new_restaurant_id := (pg_catalog.to_jsonb(new)->>'id')::uuid; end if;
  else
    if tg_op <> 'INSERT' then v_old_restaurant_id := (pg_catalog.to_jsonb(old)->>'restaurant_id')::uuid; end if;
    if tg_op <> 'DELETE' then v_new_restaurant_id := (pg_catalog.to_jsonb(new)->>'restaurant_id')::uuid; end if;
  end if;

  if v_old_restaurant_id is not null and not private.restaurant_subscription_is_active(v_old_restaurant_id) then
    raise exception using errcode = '42501', message = 'انتهت التجربة أو الاشتراك. افتح صفحة الاشتراكات لتجديد الخدمة.';
  end if;
  if v_new_restaurant_id is not null and not private.restaurant_subscription_is_active(v_new_restaurant_id) then
    raise exception using errcode = '42501', message = 'انتهت التجربة أو الاشتراك. افتح صفحة الاشتراكات لتجديد الخدمة.';
  end if;

  if tg_op = 'DELETE' then return old; end if;
  return new;
end;
$function$;

create or replace function public.delete_restaurant_for_super_admin(p_restaurant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path to 'pg_catalog', 'public', 'private'
as $function$
declare
  v_restaurant public.restaurants%rowtype;
  v_delete_user_ids uuid[] := '{}'::uuid[];
  v_all_user_count integer := 0;
  v_deleted_restaurants integer := 0;
begin
  select * into v_restaurant from public.restaurants where id = p_restaurant_id for update;
  if not found then raise exception 'restaurant_not_found' using errcode = 'P0002'; end if;

  select count(distinct candidate.user_id) into v_all_user_count
  from (
    select v_restaurant.owner_id as user_id
    union
    select staff.user_id from public.restaurant_staff staff where staff.restaurant_id = p_restaurant_id
  ) candidate where candidate.user_id is not null;

  select coalesce(array_agg(distinct candidate.user_id), '{}'::uuid[]) into v_delete_user_ids
  from (
    select v_restaurant.owner_id as user_id
    union
    select staff.user_id from public.restaurant_staff staff where staff.restaurant_id = p_restaurant_id
  ) candidate
  where candidate.user_id is not null
    and not exists (select 1 from public.super_admins sa where sa.user_id = candidate.user_id)
    and not exists (select 1 from public.restaurants r where r.owner_id = candidate.user_id and r.id <> p_restaurant_id)
    and not exists (select 1 from public.restaurant_staff rs where rs.user_id = candidate.user_id and rs.restaurant_id <> p_restaurant_id)
    and not exists (select 1 from public.restaurant_staff_signup_requests sr where sr.user_id = candidate.user_id and sr.restaurant_id <> p_restaurant_id)
    and not exists (select 1 from public.restaurant_staff_signup_requests sr where sr.reviewed_by = candidate.user_id and sr.restaurant_id <> p_restaurant_id)
    and not exists (select 1 from public.restaurant_staff_invites si where si.created_by = candidate.user_id and si.restaurant_id <> p_restaurant_id)
    and not exists (select 1 from public.restaurant_staff_invites si where si.used_by = candidate.user_id and si.restaurant_id <> p_restaurant_id)
    and not exists (select 1 from public.restaurant_staff_permissions sp where sp.updated_by = candidate.user_id and sp.restaurant_id <> p_restaurant_id)
    and not exists (
      select 1 from public.restaurant_subscription_requests ssr
      where (ssr.requested_by = candidate.user_id or ssr.reviewed_by = candidate.user_id)
        and ssr.restaurant_id <> p_restaurant_id
    )
    and not exists (
      select 1 from public.web_push_subscriptions wp
      where wp.user_id = candidate.user_id and wp.restaurant_id is distinct from p_restaurant_id
    )
    and not exists (
      select 1 from public.restaurant_applications ra
      where ra.user_id = candidate.user_id and ra.requested_slug is distinct from v_restaurant.slug
    )
    and not exists (
      select 1 from public.restaurant_applications ra
      where (ra.reviewed_by = candidate.user_id or ra.payment_confirmed_by = candidate.user_id)
        and ra.requested_slug is distinct from v_restaurant.slug
    );

  delete from public.restaurant_applications where requested_slug = v_restaurant.slug;
  perform pg_catalog.set_config('ameer.super_admin_restaurant_delete', 'on', true);
  delete from public.restaurants where id = p_restaurant_id;
  get diagnostics v_deleted_restaurants = row_count;
  if v_deleted_restaurants <> 1 then raise exception 'restaurant_delete_failed'; end if;

  return jsonb_build_object(
    'restaurant_id', p_restaurant_id,
    'restaurant_name', v_restaurant.name,
    'restaurant_slug', v_restaurant.slug,
    'candidate_user_ids', to_jsonb(v_delete_user_ids),
    'candidate_account_count', coalesce(array_length(v_delete_user_ids, 1), 0),
    'preserved_account_count', greatest(v_all_user_count - coalesce(array_length(v_delete_user_ids, 1), 0), 0)
  );
end;
$function$;

revoke all on function public.delete_restaurant_for_super_admin(uuid) from public, anon, authenticated;
grant execute on function public.delete_restaurant_for_super_admin(uuid) to service_role;
