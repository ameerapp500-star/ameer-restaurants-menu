begin;

create extension if not exists pg_cron with schema pg_catalog;
grant usage on schema cron to postgres;
grant all privileges on all tables in schema cron to postgres;

create table if not exists public.owner_subscription_notifications (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  subscription_expires_at timestamptz not null,
  event_type text not null check (event_type in ('ending_7d','ending_2d','expired')),
  title text not null,
  detail text not null,
  created_at timestamptz not null default now(),
  read_at timestamptz,
  push_dispatched_at timestamptz,
  constraint owner_subscription_notifications_once
    unique (restaurant_id, event_type, subscription_expires_at)
);

create index if not exists owner_subscription_notifications_unread_idx
  on public.owner_subscription_notifications (restaurant_id, created_at desc)
  where read_at is null;

alter table public.owner_subscription_notifications enable row level security;
revoke all on public.owner_subscription_notifications from anon, authenticated;
grant select on public.owner_subscription_notifications to authenticated;
grant update (read_at) on public.owner_subscription_notifications to authenticated;
grant all on public.owner_subscription_notifications to service_role;

drop policy if exists owner_reads_subscription_notifications
  on public.owner_subscription_notifications;
create policy owner_reads_subscription_notifications
  on public.owner_subscription_notifications
  for select to authenticated
  using (
    exists (
      select 1 from public.restaurants r
      where r.id = owner_subscription_notifications.restaurant_id
        and r.owner_id = (select auth.uid())
    )
  );

drop policy if exists owner_marks_subscription_notifications_read
  on public.owner_subscription_notifications;
create policy owner_marks_subscription_notifications_read
  on public.owner_subscription_notifications
  for update to authenticated
  using (
    exists (
      select 1 from public.restaurants r
      where r.id = owner_subscription_notifications.restaurant_id
        and r.owner_id = (select auth.uid())
    )
  )
  with check (
    exists (
      select 1 from public.restaurants r
      where r.id = owner_subscription_notifications.restaurant_id
        and r.owner_id = (select auth.uid())
    )
  );

grant execute on function public.dispatch_ameer_web_push(text, uuid, jsonb)
  to service_role;

select cron.schedule(
  'ameer-subscription-reminders',
  '0 * * * *',
  $job$
    select net.http_post(
      url := 'https://ndthxabscezowspddxbn.supabase.co/functions/v1/subscription-reminders',
      headers := jsonb_build_object(
        'Content-Type', 'application/json',
        'x-ameer-push-hook',
        (select decrypted_secret
         from vault.decrypted_secrets
         where name = 'ameer_web_push_hook_secret'
         limit 1)
      ),
      body := jsonb_build_object('triggered_at', now()),
      timeout_milliseconds := 10000
    ) as request_id;
  $job$
);

commit;
