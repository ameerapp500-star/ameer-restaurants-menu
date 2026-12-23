revoke insert, update on public.restaurant_coupons from authenticated;
grant insert (
  restaurant_id, code, description, discount_type, discount_value,
  minimum_order_total, max_discount, usage_limit, starts_at, ends_at, is_active
) on public.restaurant_coupons to authenticated;
grant update (
  code, description, discount_type, discount_value,
  minimum_order_total, max_discount, usage_limit, starts_at, ends_at, is_active
) on public.restaurant_coupons to authenticated;
