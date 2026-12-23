create or replace function public.get_super_admin_storage_usage()
returns jsonb
language plpgsql
stable
security definer
set search_path = public, storage, pg_temp
as $function$
declare v_result jsonb;
begin
  if not public.is_super_admin() then
    raise exception 'Not authorized to read platform storage usage.' using errcode='42501';
  end if;
  with active_objects as (
    select o.*,
      case when coalesce(o.metadata->>'size','') ~ '^[0-9]+$' then (o.metadata->>'size')::bigint else 0::bigint end as size_bytes
    from storage.objects o where coalesce(o.is_delete_marker,false)=false and o.archived_at is null
  ),
  media_global as (
    select count(*) filter(where bucket_id='menu-media')::bigint as object_count,
      coalesce(sum(size_bytes) filter(where bucket_id='menu-media'),0)::bigint as total_bytes,
      count(*) filter(where bucket_id='menu-media' and lower(coalesce(metadata->>'mimetype','')) like 'image/%')::bigint as image_count,
      coalesce(sum(size_bytes) filter(where bucket_id='menu-media' and lower(coalesce(metadata->>'mimetype','')) like 'image/%'),0)::bigint as image_bytes
    from active_objects
  ),
  media_by_slug as (
    select split_part(name,'/',2) as slug,
      count(*) filter(where lower(coalesce(metadata->>'mimetype','')) like 'image/%')::bigint as image_count,
      coalesce(sum(size_bytes),0)::bigint as media_bytes,
      coalesce(sum(size_bytes) filter(where lower(coalesce(metadata->>'mimetype','')) like 'image/%'),0)::bigint as image_bytes,
      count(*)::bigint as media_count,max(created_at) as last_upload_at
    from active_objects where bucket_id='menu-media' and split_part(name,'/',1)='restaurants' and split_part(name,'/',2)<>''
    group by split_part(name,'/',2)
  ),
  menu_usage as (
    select restaurant_id,count(*)::bigint as menu_rows,coalesce(sum(pg_column_size(data)),0)::bigint as menu_bytes
    from public.restaurant_menus group by restaurant_id
  ),
  order_usage as (
    select restaurant_id,count(*)::bigint as orders_count,coalesce(sum(pg_column_size(o)),0)::bigint as orders_bytes
    from public.restaurant_orders o group by restaurant_id
  ),
  review_usage as (
    select restaurant_id,count(*)::bigint as reviews_count,coalesce(sum(pg_column_size(rv)),0)::bigint as reviews_bytes
    from public.restaurant_reviews rv group by restaurant_id
  ),
  staff_usage as (
    select restaurant_id,count(*)::bigint as staff_count,coalesce(sum(pg_column_size(st)),0)::bigint as staff_bytes
    from public.restaurant_staff st group by restaurant_id
  ),
  branch_usage as (
    select restaurant_id,count(*)::bigint as branches_count,coalesce(sum(pg_column_size(br)),0)::bigint as branches_bytes
    from public.restaurant_branches br group by restaurant_id
  ),
  offer_usage as (
    select restaurant_id,count(*)::bigint as offers_count,coalesce(sum(pg_column_size(ofr)),0)::bigint as offers_bytes
    from public.restaurant_offers ofr group by restaurant_id
  ),
  issue_usage as (
    select restaurant_id,count(*)::bigint as issues_count,coalesce(sum(pg_column_size(si)),0)::bigint as issues_bytes
    from public.site_issues si group by restaurant_id
  ),
  stats_usage as (
    select restaurant_id,coalesce(sum(visits_count),0)::bigint as visits_count,
      coalesce(sum(pg_column_size(rs)),0)::bigint as stats_bytes
    from public.restaurant_stats rs group by restaurant_id
  ),
  subscription_usage as (
    select distinct on (restaurant_id) restaurant_id,plan_type,status,expires_at,trial_ends_at,
      coalesce(sum(pg_column_size(s)) over(partition by restaurant_id),0)::bigint as subscription_bytes
    from public.subscriptions s order by restaurant_id,updated_at desc nulls last,created_at desc
  ),
  coupon_usage as (
    select restaurant_id,count(*)::bigint as coupons_count,coalesce(sum(pg_column_size(c)),0)::bigint as coupons_bytes
    from public.restaurant_coupons c group by restaurant_id
  ),
  zone_usage as (
    select restaurant_id,count(*)::bigint as delivery_zones_count,coalesce(sum(pg_column_size(z)),0)::bigint as delivery_zones_bytes
    from public.restaurant_delivery_zones z group by restaurant_id
  ),
  loyalty_account_usage as (
    select restaurant_id,count(*)::bigint as loyalty_customers_count,coalesce(sum(pg_column_size(a)),0)::bigint as loyalty_accounts_bytes
    from public.restaurant_loyalty_accounts a group by restaurant_id
  ),
  loyalty_ledger_usage as (
    select restaurant_id,count(*)::bigint as loyalty_events_count,coalesce(sum(pg_column_size(l)),0)::bigint as loyalty_ledger_bytes
    from public.restaurant_loyalty_ledger l group by restaurant_id
  ),
  loyalty_settings_usage as (
    select restaurant_id,coalesce(sum(pg_column_size(ls)),0)::bigint as loyalty_settings_bytes
    from public.restaurant_loyalty_settings ls group by restaurant_id
  ),
  restaurant_rows as (
    select r.id as restaurant_id,r.name as restaurant_name,r.slug,r.is_published,
      coalesce(s.plan_type,'trial') as plan_type,coalesce(s.status,'inactive') as subscription_status,
      case when s.plan_type='trial' then null when s.plan_type='basic' then 250 when s.plan_type='pro' then 500 when s.plan_type='premium' then 1500 else null end::bigint as plan_image_limit,
      coalesce(m.image_count,0)::bigint as image_count,coalesce(m.image_bytes,0)::bigint as image_bytes,
      coalesce(m.media_count,0)::bigint as media_count,coalesce(m.media_bytes,0)::bigint as media_bytes,m.last_upload_at,
      coalesce(mu.menu_bytes,0)::bigint as menu_bytes,coalesce(ou.orders_count,0)::bigint as orders_count,
      coalesce(ou.orders_bytes,0)::bigint as orders_bytes,coalesce(ru.reviews_count,0)::bigint as reviews_count,
      coalesce(ru.reviews_bytes,0)::bigint as reviews_bytes,coalesce(st.staff_count,0)::bigint as staff_count,
      coalesce(st.staff_bytes,0)::bigint as staff_bytes,coalesce(bu.branches_count,0)::bigint as branches_count,
      coalesce(bu.branches_bytes,0)::bigint as branches_bytes,coalesce(ofu.offers_count,0)::bigint as offers_count,
      coalesce(ofu.offers_bytes,0)::bigint as offers_bytes,coalesce(iu.issues_count,0)::bigint as issues_count,
      coalesce(iu.issues_bytes,0)::bigint as issues_bytes,coalesce(su.visits_count,0)::bigint as visits_count,
      coalesce(su.stats_bytes,0)::bigint as stats_bytes,coalesce(s.subscription_bytes,0)::bigint as subscription_bytes,
      coalesce(cu.coupons_count,0)::bigint as coupons_count,coalesce(cu.coupons_bytes,0)::bigint as coupons_bytes,
      coalesce(zu.delivery_zones_count,0)::bigint as delivery_zones_count,coalesce(zu.delivery_zones_bytes,0)::bigint as delivery_zones_bytes,
      coalesce(lau.loyalty_customers_count,0)::bigint as loyalty_customers_count,coalesce(lau.loyalty_accounts_bytes,0)::bigint as loyalty_accounts_bytes,
      coalesce(llu.loyalty_events_count,0)::bigint as loyalty_events_count,coalesce(llu.loyalty_ledger_bytes,0)::bigint as loyalty_ledger_bytes,
      coalesce(lsu.loyalty_settings_bytes,0)::bigint as loyalty_settings_bytes,
      coalesce(mu.menu_bytes,0)+coalesce(ou.orders_bytes,0)+coalesce(ru.reviews_bytes,0)+coalesce(st.staff_bytes,0)
      +coalesce(bu.branches_bytes,0)+coalesce(ofu.offers_bytes,0)+coalesce(iu.issues_bytes,0)+coalesce(su.stats_bytes,0)
      +coalesce(s.subscription_bytes,0)+coalesce(cu.coupons_bytes,0)+coalesce(zu.delivery_zones_bytes,0)
      +coalesce(lau.loyalty_accounts_bytes,0)+coalesce(llu.loyalty_ledger_bytes,0)+coalesce(lsu.loyalty_settings_bytes,0) as estimated_db_bytes
    from public.restaurants r
    left join media_by_slug m on m.slug=r.slug
    left join menu_usage mu on mu.restaurant_id=r.id
    left join order_usage ou on ou.restaurant_id=r.id
    left join review_usage ru on ru.restaurant_id=r.id
    left join staff_usage st on st.restaurant_id=r.id
    left join branch_usage bu on bu.restaurant_id=r.id
    left join offer_usage ofu on ofu.restaurant_id=r.id
    left join issue_usage iu on iu.restaurant_id=r.id
    left join stats_usage su on su.restaurant_id=r.id
    left join subscription_usage s on s.restaurant_id=r.id
    left join coupon_usage cu on cu.restaurant_id=r.id
    left join zone_usage zu on zu.restaurant_id=r.id
    left join loyalty_account_usage lau on lau.restaurant_id=r.id
    left join loyalty_ledger_usage llu on llu.restaurant_id=r.id
    left join loyalty_settings_usage lsu on lsu.restaurant_id=r.id
  )
  select jsonb_build_object(
    'generated_at',now(),
    'global',jsonb_build_object(
      'restaurants_count',(select count(*) from public.restaurants),
      'database_bytes',pg_database_size(current_database()),
      'media_bytes',coalesce((select total_bytes from media_global),0),
      'media_objects',coalesce((select object_count from media_global),0),
      'image_bytes',coalesce((select image_bytes from media_global),0),
      'image_count',coalesce((select image_count from media_global),0),
      'unassigned_media_bytes',coalesce((select sum(m.media_bytes) from media_by_slug m left join public.restaurants r on r.slug=m.slug where r.id is null),0)
    ),
    'restaurants',coalesce((select jsonb_agg(to_jsonb(rr) order by rr.restaurant_name) from restaurant_rows rr),'[]'::jsonb)
  ) into v_result;
  return v_result;
end;
$function$;
revoke all on function public.get_super_admin_storage_usage() from public;
revoke all on function public.get_super_admin_storage_usage() from anon;
grant execute on function public.get_super_admin_storage_usage() to authenticated;
