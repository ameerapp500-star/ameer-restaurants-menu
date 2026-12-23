create or replace function private.prevent_used_coupon_code_change()
returns trigger language plpgsql security definer
set search_path=pg_catalog,public,pg_temp
as $function$
begin
  if new.code is distinct from old.code and old.usage_count>0 then
    raise exception 'لا يمكن تغيير رمز كوبون استُخدم سابقاً؛ أوقفه وأنشئ كوبوناً جديداً.';
  end if;
  return new;
end;
$function$;
drop trigger if exists restaurant_coupons_keep_used_code on public.restaurant_coupons;
create trigger restaurant_coupons_keep_used_code
before update of code on public.restaurant_coupons
for each row execute function private.prevent_used_coupon_code_change();
revoke all on function private.prevent_used_coupon_code_change() from public,anon,authenticated;
