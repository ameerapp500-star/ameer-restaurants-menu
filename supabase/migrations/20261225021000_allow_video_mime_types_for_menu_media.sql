-- Allow the closed-screen banner formats already accepted by the owner UI.
-- Keep the existing 15 MiB per-file limit and restrict uploads to the five
-- explicit image/video MIME types supported by the feature.
do $$
begin
  if not exists (select 1 from storage.buckets where id = 'menu-media') then
    raise exception 'Storage bucket menu-media does not exist';
  end if;
end
$$;

update storage.buckets
set allowed_mime_types = array[
  'image/jpeg',
  'image/png',
  'image/webp',
  'video/mp4',
  'video/webm'
]::text[]
where id = 'menu-media';
