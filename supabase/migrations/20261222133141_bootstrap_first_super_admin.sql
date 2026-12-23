insert into public.super_admins (user_id) values ('8b976efa-14c8-4d9b-a33e-6436afc2bc1d'::uuid) on conflict (user_id) do nothing;
