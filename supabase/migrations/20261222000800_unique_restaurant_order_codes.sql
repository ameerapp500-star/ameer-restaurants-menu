begin;

create unique index if not exists restaurant_orders_restaurant_code_key
  on public.restaurant_orders (restaurant_id, order_code);

commit;
