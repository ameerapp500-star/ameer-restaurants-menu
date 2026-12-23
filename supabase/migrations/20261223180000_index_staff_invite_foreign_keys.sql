-- Cover the foreign keys on the staff invitation table to keep joins and deletes efficient.
create index if not exists restaurant_staff_invites_branch_id_idx
  on public.restaurant_staff_invites(branch_id)
  where branch_id is not null;

create index if not exists restaurant_staff_invites_created_by_idx
  on public.restaurant_staff_invites(created_by);

create index if not exists restaurant_staff_invites_used_by_idx
  on public.restaurant_staff_invites(used_by)
  where used_by is not null;
