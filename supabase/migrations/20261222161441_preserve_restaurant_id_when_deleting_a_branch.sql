
alter table public.restaurant_staff drop constraint if exists restaurant_staff_restaurant_id_branch_id_fkey;
alter table public.restaurant_staff add constraint restaurant_staff_branch_fk
 foreign key (restaurant_id,branch_id) references public.restaurant_branches(restaurant_id,id) on delete set null (branch_id);
alter table public.restaurant_orders drop constraint if exists restaurant_orders_branch_fk;
alter table public.restaurant_orders add constraint restaurant_orders_branch_fk
 foreign key (restaurant_id,branch_id) references public.restaurant_branches(restaurant_id,id) on delete set null (branch_id);

