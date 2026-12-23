-- Employee self-registration requests. A request never grants restaurant access until an owner approves it.
create table if not exists public.restaurant_staff_signup_requests (
  id uuid primary key default gen_random_uuid(),
  restaurant_id uuid not null references public.restaurants(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  email text not null,
  status text not null default 'pending' check (status in ('pending','approved','rejected')),
  role text check (role is null or role in ('manager','order_manager','menu_editor')),
  branch_id uuid references public.restaurant_branches(id) on delete set null,
  reviewed_by uuid references auth.users(id) on delete set null,
  reviewed_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (restaurant_id,user_id)
);
create index if not exists restaurant_staff_signup_requests_owner_idx
  on public.restaurant_staff_signup_requests(restaurant_id,status,created_at);
alter table public.restaurant_staff_signup_requests enable row level security;
revoke all on public.restaurant_staff_signup_requests from anon, authenticated;

create or replace function public.capture_staff_signup_request()
returns trigger
language plpgsql
security definer
set search_path = pg_catalog, public, auth
as $$
declare v_slug text; v_restaurant_id uuid;
begin
  if coalesce(new.raw_user_meta_data->>'ameer_staff_signup','false') <> 'true' then
    return new;
  end if;
  v_slug := lower(trim(coalesce(new.raw_user_meta_data->>'ameer_staff_restaurant_slug','')));
  if v_slug = '' or length(v_slug) > 63 then return new; end if;
  select id into v_restaurant_id from public.restaurants where slug = v_slug limit 1;
  if v_restaurant_id is null then return new; end if;
  if exists(select 1 from public.restaurants where id=v_restaurant_id and owner_id=new.id) then return new; end if;
  insert into public.restaurant_staff_signup_requests(restaurant_id,user_id,email)
  values(v_restaurant_id,new.id,coalesce(new.email,''))
  on conflict(restaurant_id,user_id) do nothing;
  return new;
end;
$$;
revoke all on function public.capture_staff_signup_request() from public, anon, authenticated;
drop trigger if exists on_auth_user_created_capture_staff_request on auth.users;
create trigger on_auth_user_created_capture_staff_request
after insert on auth.users
for each row execute function public.capture_staff_signup_request();

create or replace function public.get_restaurant_staff_signup_requests(p_restaurant_id uuid)
returns table(id uuid,email text,created_at timestamptz)
language plpgsql stable security definer
set search_path = pg_catalog, public, private
as $$
begin
  if not private.is_restaurant_owner_or_admin(p_restaurant_id) then
    raise exception 'غير مخول لعرض طلبات الموظفين';
  end if;
  return query
    select r.id,r.email,r.created_at
    from public.restaurant_staff_signup_requests r
    where r.restaurant_id=p_restaurant_id and r.status='pending'
    order by r.created_at asc;
end;
$$;

create or replace function public.review_restaurant_staff_signup_request(
  p_request_id uuid,
  p_decision text,
  p_role text default null,
  p_branch_id uuid default null
)
returns void
language plpgsql security definer
set search_path = pg_catalog, public, private, auth
as $$
declare v_req public.restaurant_staff_signup_requests%rowtype;
declare v_owner uuid; v_count integer; v_limit integer;
begin
  select * into v_req from public.restaurant_staff_signup_requests where id=p_request_id for update;
  if not found then raise exception 'طلب الموظف غير موجود'; end if;
  select owner_id into v_owner from public.restaurants where id=v_req.restaurant_id;
  if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then
    raise exception 'غير مخول لمراجعة طلب الموظف';
  end if;
  if v_req.status <> 'pending' then raise exception 'تمت مراجعة هذا الطلب مسبقاً'; end if;
  if p_decision='reject' then
    update public.restaurant_staff_signup_requests
      set status='rejected',reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now()
      where id=p_request_id;
    return;
  end if;
  if p_decision <> 'approve' then raise exception 'قرار المراجعة غير صالح'; end if;
  if p_role not in ('manager','order_manager','menu_editor') then raise exception 'صلاحية الموظف غير صحيحة'; end if;
  if v_req.user_id=v_owner then raise exception 'لا يمكن إضافة المالك كموظف'; end if;
  if p_branch_id is not null and not exists(
    select 1 from public.restaurant_branches
    where id=p_branch_id and restaurant_id=v_req.restaurant_id and is_active
  ) then raise exception 'الفرع المحدد غير صالح'; end if;
  select max_staff into v_limit from private.restaurant_plan_resource_limits(v_req.restaurant_id);
  select count(*) into v_count from public.restaurant_staff
    where restaurant_id=v_req.restaurant_id and is_active and user_id<>v_req.user_id;
  if v_count >= coalesce(v_limit,1) then
    raise exception 'وصلت حد الموظفين في باقتك: الحد %',coalesce(v_limit,1);
  end if;
  insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active)
    values(v_req.restaurant_id,v_req.user_id,p_branch_id,p_role,true)
    on conflict(restaurant_id,user_id) do update
      set branch_id=excluded.branch_id,role=excluded.role,is_active=true,updated_at=now();
  update public.restaurant_staff_signup_requests
    set status='approved',role=p_role,branch_id=p_branch_id,reviewed_by=auth.uid(),reviewed_at=now(),updated_at=now()
    where id=p_request_id;
end;
$$;

create or replace function public.get_my_staff_signup_status()
returns table(restaurant_name text,restaurant_slug text,status text,role text,created_at timestamptz)
language sql stable security definer
set search_path = pg_catalog, public, auth
as $$
  select r.name,r.slug,q.status,q.role,q.created_at
  from public.restaurant_staff_signup_requests q
  join public.restaurants r on r.id=q.restaurant_id
  where q.user_id=(select auth.uid())
  order by q.created_at desc;
$$;

revoke all on function public.get_restaurant_staff_signup_requests(uuid) from public, anon;
revoke all on function public.review_restaurant_staff_signup_request(uuid,text,text,uuid) from public, anon;
revoke all on function public.get_my_staff_signup_status() from public, anon;
grant execute on function public.get_restaurant_staff_signup_requests(uuid) to authenticated;
grant execute on function public.review_restaurant_staff_signup_request(uuid,text,text,uuid) to authenticated;
grant execute on function public.get_my_staff_signup_status() to authenticated;

