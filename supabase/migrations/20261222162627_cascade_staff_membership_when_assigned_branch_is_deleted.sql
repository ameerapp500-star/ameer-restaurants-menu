
alter table public.restaurant_staff drop constraint if exists restaurant_staff_branch_fk;
alter table public.restaurant_staff add constraint restaurant_staff_branch_fk
 foreign key(restaurant_id,branch_id) references public.restaurant_branches(restaurant_id,id) on delete cascade;

