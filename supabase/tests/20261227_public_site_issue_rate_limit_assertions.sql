-- Read-only assertions for the public site-issue rate limit.
do $$
declare
  v_definition text;
begin
  if not exists (
    select 1 from pg_trigger
    where tgname = 'site_issues_public_rate_limit'
      and tgrelid = 'public.site_issues'::regclass
      and not tgisinternal
  ) then
    raise exception 'FAIL: site issue rate-limit trigger is missing';
  end if;

  if not exists (
    select 1 from pg_trigger
    where tgname = 'web_push_new_site_issue'
      and tgrelid = 'public.site_issues'::regclass
      and not tgisinternal
  ) then
    raise exception 'FAIL: customer issue push notification trigger is missing';
  end if;

  select pg_get_functiondef('private.enforce_public_submission_rate_limit()'::regprocedure)
    into v_definition;
  if position('site_issues' in v_definition) = 0
     or position('v_action := ''issue''' in v_definition) = 0 then
    raise exception 'FAIL: rate-limit function does not handle site issues';
  end if;

  if position('cf-connecting-ip' in v_definition) = 0
     or position('تعذر التحقق من اتصالك لإرسال البلاغ' in v_definition) = 0 then
    raise exception 'FAIL: site issue rate limit does not fail closed without gateway client IP';
  end if;

  if not exists (
    select 1 from pg_constraint
    where conrelid = 'private.public_submission_rate_limits'::regclass
      and conname = 'public_submission_rate_limits_action_check'
      and pg_get_constraintdef(oid) like '%issue%'
  ) then
    raise exception 'FAIL: issue action bucket is missing from rate-limit table';
  end if;

  if has_table_privilege('anon', 'private.public_submission_rate_limits', 'SELECT')
     or has_table_privilege('authenticated', 'private.public_submission_rate_limits', 'SELECT') then
    raise exception 'FAIL: client roles can read private rate-limit records';
  end if;

  raise notice 'PASS: site issue rate limit is installed, private, fails closed without gateway IP, and preserves the existing push notification trigger.';
end;
$$;
