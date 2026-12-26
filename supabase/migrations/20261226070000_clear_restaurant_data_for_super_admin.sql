begin;

create or replace function public.clear_restaurant_data_for_super_admin(p_restaurant_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = pg_catalog, public, private
as $function$
declare
  v_restaurant public.restaurants%rowtype;
  v_rows bigint := 0;
  v_counts jsonb := '{}'::jsonb;
begin
  -- EXECUTE is revoked from PUBLIC/anon/authenticated and granted only to service_role.
  -- Do not inspect request.jwt.claim.role here: service-role API keys may not
  -- populate that legacy claim setting, which would reject legitimate RPC calls.

  select * into v_restaurant
  from public.restaurants
  where id = p_restaurant_id
  for update;

  if not found then
    raise exception 'restaurant_not_found' using errcode = 'P0002';
  end if;

  -- Remove tenant-scoped operational and derived records only.
  -- Keep the restaurant shell and every Auth user; other restaurants are untouched.
  delete from private.public_analytics_dedup where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('public_analytics_dedup', v_rows);

  delete from private.public_submission_rate_limits where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('public_submission_rate_limits', v_rows);

  delete from public.restaurant_staff_permissions where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_staff_permissions', v_rows);

  delete from public.web_push_subscriptions where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('web_push_subscriptions', v_rows);

  delete from public.restaurant_staff_signup_requests where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_staff_signup_requests', v_rows);

  delete from public.restaurant_staff_invites where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_staff_invites', v_rows);

  delete from public.restaurant_staff where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_staff', v_rows);

  delete from public.restaurant_loyalty_ledger where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_loyalty_ledger', v_rows);

  delete from public.restaurant_loyalty_accounts where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_loyalty_accounts', v_rows);

  delete from public.restaurant_loyalty_settings where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_loyalty_settings', v_rows);

  delete from public.restaurant_orders where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_orders', v_rows);

  delete from public.restaurant_reviews where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_reviews', v_rows);

  delete from public.site_issues where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('site_issues', v_rows);

  delete from public.restaurant_offers where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_offers', v_rows);

  delete from public.restaurant_coupons where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_coupons', v_rows);

  delete from public.restaurant_delivery_zones where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_delivery_zones', v_rows);

  delete from public.restaurant_branches where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_branches', v_rows);

  delete from public.restaurant_subscription_requests where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_subscription_requests', v_rows);

  delete from public.subscriptions where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('subscriptions', v_rows);

  delete from public.restaurant_applications
  where requested_slug = v_restaurant.slug
    and user_id = v_restaurant.owner_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_applications', v_rows);

  delete from public.restaurant_monthly_analytics where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_monthly_analytics', v_rows);

  delete from public.restaurant_stats where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_stats', v_rows);

  delete from public.restaurant_menus where restaurant_id = p_restaurant_id;
  get diagnostics v_rows = row_count;
  v_counts := v_counts || jsonb_build_object('restaurant_menus', v_rows);

  update public.restaurants
  set is_published = false,
      maintenance_mode = false,
      updated_at = now()
  where id = p_restaurant_id;

  return jsonb_build_object(
    'restaurant_id', p_restaurant_id,
    'restaurant_name', v_restaurant.name,
    'restaurant_slug', v_restaurant.slug,
    'cleared_counts', v_counts,
    'restaurant_preserved', true,
    'owner_and_staff_auth_accounts_preserved', true
  );
end;
$function$;

revoke all on function public.clear_restaurant_data_for_super_admin(uuid) from public, anon, authenticated;
grant execute on function public.clear_restaurant_data_for_super_admin(uuid) to service_role;

commit;
