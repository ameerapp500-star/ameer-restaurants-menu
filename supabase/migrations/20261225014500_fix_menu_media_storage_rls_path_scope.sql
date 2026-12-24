-- Fix menu-media RLS path resolution for restaurant-owned uploads.
-- The previous policy expansion resolved the restaurant alias's "name" column
-- instead of storage.objects.name, rejecting valid uploads with an RLS error.
-- Keep uploads restricted to the authenticated restaurant owner, super admin,
-- or staff explicitly granted the media section.

create or replace function private.can_manage_menu_media_object(p_object_name text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public, private
as $$
  select
    case
      when coalesce(split_part(p_object_name, '/', 1), '') <> 'restaurants'
        or coalesce(split_part(p_object_name, '/', 2), '') = ''
      then false
      else exists (
        select 1
        from public.restaurants r
        where r.slug = split_part(p_object_name, '/', 2)
          and (
            private.is_restaurant_owner_or_admin(r.id)
            or private.staff_has_section_permission(r.id, 't-media')
          )
      )
    end;
$$;

revoke all on function private.can_manage_menu_media_object(text) from public, anon;
grant execute on function private.can_manage_menu_media_object(text) to authenticated;

drop policy if exists menu_media_owner_upload on storage.objects;
create policy menu_media_owner_upload
on storage.objects
for insert
to authenticated
with check (
  bucket_id = 'menu-media'
  and private.can_manage_menu_media_object(name)
);

drop policy if exists menu_media_owner_update on storage.objects;
create policy menu_media_owner_update
on storage.objects
for update
to authenticated
using (
  bucket_id = 'menu-media'
  and private.can_manage_menu_media_object(name)
)
with check (
  bucket_id = 'menu-media'
  and private.can_manage_menu_media_object(name)
);

drop policy if exists menu_media_owner_delete on storage.objects;
create policy menu_media_owner_delete
on storage.objects
for delete
to authenticated
using (
  bucket_id = 'menu-media'
  and private.can_manage_menu_media_object(name)
);
