-- Applied to the isolated AMEER Menu Supabase project on 2026-12-22.
-- Enforce category availability at the database boundary, require verified staff
-- email before approval, and cover staff signup request foreign keys with indexes.

create or replace function private.validate_public_order(
  p_restaurant_id uuid,
  p_items jsonb,
  p_total numeric,
  p_order_type text
)
returns boolean
language plpgsql
security definer
set search_path = pg_catalog, public, private, pg_temp
as $function$
declare
  v_menu jsonb;
  v_item jsonb;
  v_menu_item jsonb;
  v_variant jsonb;
  v_category jsonb;
  v_category_availability text;
  v_qty integer;
  v_price numeric;
  v_base_price numeric;
  v_candidate numeric;
  v_best_price numeric;
  v_expected numeric := 0;
  v_fee numeric := 0;
  v_variant_label text;
  v_raw text;
  v_offer record;
begin
  if p_restaurant_id is null
     or p_total is null
     or p_total < 0
     or p_order_type not in ('delivery','pickup','dine_in')
     or jsonb_typeof(p_items) <> 'array'
     or jsonb_array_length(p_items) < 1
     or jsonb_array_length(p_items) > 100 then
    return false;
  end if;

  if not public.get_public_restaurant_status(p_restaurant_id) then
    return false;
  end if;

  select data into v_menu
  from public.restaurant_menus
  where restaurant_id = p_restaurant_id;

  if v_menu is null
     or jsonb_typeof(v_menu->'items') <> 'array'
     or coalesce((v_menu->'restaurant'->>'orderingEnabled')::boolean, true) = false then
    return false;
  end if;

  for v_item in select value from jsonb_array_elements(p_items)
  loop
    if coalesce(v_item->>'qty','') !~ '^[1-9][0-9]{0,2}$' then
      return false;
    end if;

    v_qty := (v_item->>'qty')::integer;
    if v_qty > 100 then
      return false;
    end if;

    select value into v_menu_item
    from jsonb_array_elements(v_menu->'items')
    where value->>'id' = v_item->>'id'
    limit 1;

    if v_menu_item is null
       or coalesce((v_menu_item->>'available')::boolean, true) = false
       or coalesce(v_item->>'name','') <> coalesce(v_menu_item->>'name','') then
      return false;
    end if;

    -- Mirror the storefront's four-state category availability behavior.
    -- Legacy/virtual categories without a matching category record stay orderable.
    v_category := null;
    v_category_availability := 'available';
    if jsonb_typeof(v_menu->'categories') = 'array'
       and nullif(v_menu_item->>'categoryId','') is not null then
      select value into v_category
      from jsonb_array_elements(v_menu->'categories')
      where value->>'id' = v_menu_item->>'categoryId'
      limit 1;

      if v_category is not null then
        v_category_availability := coalesce(
          nullif(v_category->>'availability',''),
          case when coalesce((v_category->>'comingSoon')::boolean, false)
            then 'coming_soon' else 'available' end
        );
        if v_category_availability not in ('available','coming_soon','sold_out','unavailable') then
          v_category_availability := 'available';
        end if;
        if v_category_availability <> 'available' then
          return false;
        end if;
      end if;
    end if;

    v_variant_label := coalesce(v_item->>'variant','');
    v_variant := null;

    if jsonb_typeof(v_menu_item->'variants') = 'array'
       and jsonb_array_length(v_menu_item->'variants') > 0 then
      select value into v_variant
      from jsonb_array_elements(v_menu_item->'variants')
      where value->>'label' = v_variant_label
      limit 1;

      if v_variant is null then
        return false;
      end if;

      v_price := coalesce(nullif(v_variant->>'price','')::numeric,0);
      if v_price <= 0 then
        v_price := coalesce(nullif(v_menu_item->>'price','')::numeric,0);
      end if;
    else
      if v_variant_label <> '' then
        return false;
      end if;
      v_price := coalesce(nullif(v_menu_item->>'price','')::numeric,0);
    end if;

    if v_price <= 0 then
      v_raw := substring(coalesce(v_menu_item->>'name','') from '\\(([0-9][0-9,]*)\\)');
      if v_raw is not null then
        v_price := replace(v_raw,',','')::numeric;
      end if;
    end if;

    v_base_price := v_price;
    v_best_price := v_price;

    for v_offer in
      select discount_type,discount_value
      from public.restaurant_offers
      where restaurant_id = p_restaurant_id
        and is_active
        and (starts_at is null or starts_at <= now())
        and (ends_at is null or ends_at > now())
        and (
          applies_to = 'all'
          or (applies_to = 'category' and target_ids @> array[coalesce(v_menu_item->>'categoryId','')])
          or (applies_to = 'items' and target_ids @> array[coalesce(v_menu_item->>'id','')])
        )
    loop
      if v_offer.discount_type = 'percent' then
        v_candidate := v_base_price * (1 - v_offer.discount_value / 100);
      else
        v_candidate := greatest(v_base_price * 0.1,v_base_price - v_offer.discount_value);
      end if;
      if v_candidate < v_best_price then
        v_best_price := v_candidate;
      end if;
    end loop;

    v_price := round(v_best_price,2);
    if v_price <= 0 or coalesce(nullif(v_item->>'price','')::numeric,-1) <> v_price then
      return false;
    end if;

    v_expected := v_expected + v_price * v_qty;
    v_menu_item := null;
  end loop;

  if p_order_type = 'delivery' then
    v_fee := greatest(coalesce(nullif(v_menu->'restaurant'->>'deliveryFee','')::numeric,0),0);
  end if;

  return p_total = v_expected + v_fee;
exception when others then
  return false;
end;
$function$;

create or replace function public.review_restaurant_staff_signup_request(
  p_request_id uuid,
  p_decision text,
  p_role text default null,
  p_branch_id uuid default null
)
returns void
language plpgsql
security definer
set search_path = pg_catalog, public, private, auth
as $function$
declare
  v_req public.restaurant_staff_signup_requests%rowtype;
  v_owner uuid;
  v_count integer;
  v_limit integer;
  v_email_confirmed_at timestamptz;
begin
  select * into v_req
  from public.restaurant_staff_signup_requests
  where id = p_request_id
  for update;

  if not found then
    raise exception 'طلب الموظف غير موجود';
  end if;

  select owner_id into v_owner
  from public.restaurants
  where id = v_req.restaurant_id;

  if v_owner is distinct from (select auth.uid()) and not public.is_super_admin() then
    raise exception 'غير مخول لمراجعة طلب الموظف';
  end if;

  if v_req.status <> 'pending' then
    raise exception 'تمت مراجعة هذا الطلب مسبقاً';
  end if;

  if p_decision = 'reject' then
    update public.restaurant_staff_signup_requests
    set status = 'rejected',
        reviewed_by = auth.uid(),
        reviewed_at = now(),
        updated_at = now()
    where id = p_request_id;
    return;
  end if;

  if p_decision <> 'approve' then
    raise exception 'قرار المراجعة غير صالح';
  end if;

  if p_role not in ('manager','order_manager','menu_editor') then
    raise exception 'صلاحية الموظف غير صحيحة';
  end if;

  if v_req.user_id = v_owner then
    raise exception 'لا يمكن إضافة المالك كموظف';
  end if;

  select u.email_confirmed_at into v_email_confirmed_at
  from auth.users u
  where u.id = v_req.user_id;

  if v_email_confirmed_at is null then
    raise exception 'يجب على الموظف تأكيد البريد الإلكتروني قبل الموافقة على طلب الانضمام';
  end if;

  if p_branch_id is not null and not exists (
    select 1
    from public.restaurant_branches
    where id = p_branch_id
      and restaurant_id = v_req.restaurant_id
      and is_active
  ) then
    raise exception 'الفرع المحدد غير صالح';
  end if;

  select max_staff into v_limit
  from private.restaurant_plan_resource_limits(v_req.restaurant_id);

  select count(*) into v_count
  from public.restaurant_staff
  where restaurant_id = v_req.restaurant_id
    and is_active
    and user_id <> v_req.user_id;

  if v_count >= coalesce(v_limit,1) then
    raise exception 'وصلت حد الموظفين في باقتك: الحد %',coalesce(v_limit,1);
  end if;

  insert into public.restaurant_staff(restaurant_id,user_id,branch_id,role,is_active)
  values(v_req.restaurant_id,v_req.user_id,p_branch_id,p_role,true)
  on conflict(restaurant_id,user_id) do update
  set branch_id = excluded.branch_id,
      role = excluded.role,
      is_active = true,
      updated_at = now();

  update public.restaurant_staff_signup_requests
  set status = 'approved',
      role = p_role,
      branch_id = p_branch_id,
      reviewed_by = auth.uid(),
      reviewed_at = now(),
      updated_at = now()
  where id = p_request_id;
end;
$function$;

create index if not exists restaurant_staff_signup_requests_branch_id_idx
  on public.restaurant_staff_signup_requests(branch_id);
create index if not exists restaurant_staff_signup_requests_reviewed_by_idx
  on public.restaurant_staff_signup_requests(reviewed_by);
create index if not exists restaurant_staff_signup_requests_user_id_idx
  on public.restaurant_staff_signup_requests(user_id);
