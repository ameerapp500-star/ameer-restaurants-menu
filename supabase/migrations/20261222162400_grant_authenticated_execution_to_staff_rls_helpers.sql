
grant usage on schema private to authenticated;
grant execute on function private.is_restaurant_owner_or_admin(uuid),private.is_restaurant_staff(uuid,text[]),private.staff_can_access_order(uuid,uuid,text[]) to authenticated;

