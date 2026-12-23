
create or replace function public.get_restaurant_plan_usage(p_restaurant_id uuid)
returns jsonb language plpgsql security definer set search_path=pg_catalog,public,storage,private
as $$
declare v_slug text;v_owner uuid;v_items integer:=0;v_images integer:=0;v_staff integer:=0;v_branches integer:=0;v_limits record;
begin
 select r.slug,r.owner_id into v_slug,v_owner from public.restaurants r where r.id=p_restaurant_id;
 if not found then raise exception 'المطعم غير موجود';end if;
 if v_owner is distinct from auth.uid() and not public.is_super_admin()
   and not private.is_restaurant_staff(p_restaurant_id,array['manager','order_manager','menu_editor']) then
   raise exception 'غير مخول لعرض استخدام هذا المطعم';
 end if;
 select * into v_limits from private.plan_limits_for_restaurant(p_restaurant_id);
 select coalesce(jsonb_array_length(m.data->'items'),0) into v_items from public.restaurant_menus m where m.restaurant_id=p_restaurant_id;
 select count(*)::integer into v_images from storage.objects o where o.bucket_id='menu-media'
 and (storage.foldername(o.name))[1]='restaurants' and (storage.foldername(o.name))[2]=v_slug and o.archived_at is null and not o.is_delete_marker;
 select count(*)::integer into v_staff from public.restaurant_staff s where s.restaurant_id=p_restaurant_id and s.is_active;
 select count(*)::integer into v_branches from public.restaurant_branches b where b.restaurant_id=p_restaurant_id and b.is_active;
 return jsonb_build_object('plan_type',v_limits.plan_type,'items_used',coalesce(v_items,0),'item_limit',v_limits.max_items,
 'images_used',v_images,'image_limit',v_limits.max_images,'staff_used',v_staff,'staff_limit',(select max_staff from private.restaurant_plan_resource_limits(p_restaurant_id)),
 'branches_used',v_branches,'branch_limit',(select max_branches from private.restaurant_plan_resource_limits(p_restaurant_id)));
end;
$$;
revoke all on function public.get_restaurant_plan_usage(uuid) from public,anon;
grant execute on function public.get_restaurant_plan_usage(uuid) to authenticated;

