begin;

revoke all on function public.sync_restaurant_order_count() from public, anon, authenticated;
revoke all on function public.record_public_visit(uuid) from public, authenticated;
grant execute on function public.record_public_visit(uuid) to anon;

commit;
