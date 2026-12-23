
drop policy if exists restaurant_menus_staff_select on public.restaurant_menus;
drop policy if exists restaurant_menus_staff_update on public.restaurant_menus;
drop policy if exists restaurant_orders_staff_select on public.restaurant_orders;
drop policy if exists restaurant_orders_staff_update on public.restaurant_orders;
drop policy if exists restaurant_orders_staff_delete on public.restaurant_orders;
drop policy if exists restaurants_staff_select on public.restaurants;
drop policy if exists subscriptions_staff_select on public.subscriptions;

drop policy if exists restaurant_menus_owner_select on public.restaurant_menus;
create policy restaurant_menus_owner_select on public.restaurant_menus for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin() or private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']));
drop policy if exists restaurant_menus_owner_update on public.restaurant_menus;
create policy restaurant_menus_owner_update on public.restaurant_menus for update to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin() or private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin() or private.is_restaurant_staff(restaurant_id,array['manager','menu_editor']));

drop policy if exists restaurant_orders_owner_select on public.restaurant_orders;
create policy restaurant_orders_owner_select on public.restaurant_orders for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin() or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_owner_update on public.restaurant_orders;
create policy restaurant_orders_owner_update on public.restaurant_orders for update to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin() or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']))
with check(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin() or private.staff_can_access_order(restaurant_id,branch_id,array['manager','order_manager']));
drop policy if exists restaurant_orders_owner_delete on public.restaurant_orders;
create policy restaurant_orders_owner_delete on public.restaurant_orders for delete to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin() or private.staff_can_access_order(restaurant_id,branch_id,array['manager']));

drop policy if exists restaurants_owner_select on public.restaurants;
create policy restaurants_owner_select on public.restaurants for select to authenticated
using(owner_id=(select auth.uid()) or public.is_super_admin() or private.is_restaurant_staff(id,array['manager','order_manager','menu_editor']));
drop policy if exists subscriptions_owner_select on public.subscriptions;
create policy subscriptions_owner_select on public.subscriptions for select to authenticated
using(exists(select 1 from public.restaurants r where r.id=restaurant_id and r.owner_id=(select auth.uid()))
 or public.is_super_admin() or private.is_restaurant_staff(restaurant_id,array['manager','order_manager','menu_editor']));

create index if not exists restaurant_staff_restaurant_branch_idx on public.restaurant_staff(restaurant_id,branch_id);

