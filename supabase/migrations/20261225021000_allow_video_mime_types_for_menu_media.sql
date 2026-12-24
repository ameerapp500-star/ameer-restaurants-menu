-- Allow the closed-screen banner formats already accepted by the owner UI.
-- Limit each upload to 10 MiB to reduce storage consumption.
do $$
begin
  if not exists (select 1 from storage.buckets where id = 'menu-media') then
    raise exception 'Storage bucket menu-media does not exist';
  end if;
end
$$;

update storage.buckets
set
  allowed_mime_types = array[
    'image/jpeg',
    'image/png',
    'image/webp',
    'video/mp4',
    'video/webm'
  ]::text[],
  file_size_limit = 10485760
where id = 'menu-media';
