begin;
create index if not exists restaurant_applications_payment_confirmed_by_idx
  on public.restaurant_applications(payment_confirmed_by)
  where payment_confirmed_by is not null;
commit;
