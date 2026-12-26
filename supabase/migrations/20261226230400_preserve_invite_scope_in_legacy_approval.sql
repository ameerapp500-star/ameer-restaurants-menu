create or replace function public.review_restaurant_staff_signup_request(p_request_id uuid,p_decision text,p_role text default null,p_branch_id uuid default null)
returns void language sql security definer set search_path='pg_catalog','public'
as $$
 select public.review_restaurant_staff_signup_request(
   p_request_id,p_decision,p_role,
   case when p_branch_id is not null then 'specific'
        when exists(select 1 from public.restaurant_staff_signup_requests q where q.id=p_request_id and q.branch_scope='main') then 'main'
        else 'all' end,
   p_branch_id
 )
$$;
revoke all on function public.review_restaurant_staff_signup_request(uuid,text,text,uuid) from public,anon;
grant execute on function public.review_restaurant_staff_signup_request(uuid,text,text,uuid) to authenticated;
notify pgrst,'reload schema';