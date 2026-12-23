create index if not exists restaurant_loyalty_ledger_restaurant_idx on public.restaurant_loyalty_ledger(restaurant_id);
create index if not exists restaurant_orders_delivery_zone_idx on public.restaurant_orders(delivery_zone_id) where delivery_zone_id is not null;
