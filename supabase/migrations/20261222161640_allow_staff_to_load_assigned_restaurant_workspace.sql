
drop policy if exists restaurants_staff_select on public.restaurants;
create policy restaurants_staff_select on public.restaurants for select to authenticated
using(private.is_restaurant_staff(id,array['manager','order_manager','menu_editor']));
drop policy if exists subscriptions_staff_select on public.subscriptions;
create policy subscriptions_staff_select on public.subscriptions for select to authenticated
using(private.is_restaurant_staff(restaurant_id,array['manager','order_manager','menu_editor']));

