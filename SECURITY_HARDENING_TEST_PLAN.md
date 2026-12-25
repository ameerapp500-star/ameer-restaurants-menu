# Pre-launch security hardening test plan

Branch: `security/prelaunch-hardening-2026-12-25`

## Scope and safety

- Use only a local Supabase stack or a disposable test project with two synthetic restaurants and two synthetic owner accounts.
- Do not use the production restaurant as a fixture.
- Do not use real customer phone numbers, real orders, or WhatsApp delivery.
- Do not apply this migration to the linked production Supabase project without separate explicit approval.
- Do not deploy either Edge Function without separate explicit approval.

## 1. Static database assertions

After applying the migration to a local/disposable database, run:

```sql
\i supabase/tests/20261225_prelaunch_security_hardening_assertions.sql
```

Expected: one PASS notice and no exceptions.

## 2. Public review privacy and tenant isolation

Create two synthetic restaurants, each with its own active trial/paid subscription and separate owner account. Add at least two approved reviews and one unapproved review per restaurant. Use fake names and fake phone numbers.

| Test | Expected |
|---|---|
| Anonymous SELECT directly from `public.restaurant_reviews` | Permission denied |
| Anonymous call to `get_public_restaurant_reviews(slug_A)` | Only approved reviews for restaurant A |
| Anonymous call to `get_public_restaurant_reviews(slug_B)` | Only approved reviews for restaurant B |
| Public RPC result columns | rating, customer_name, comment, created_at only |
| Read unapproved review through public RPC | Not returned |
| Owner A reads base table through authenticated client | Only restaurant A rows |
| Owner A attempts to read restaurant B base rows | No rows |
| Anonymous caller inspects function output | No customer_phone or other private columns |

## 3. Subscription expiry enforcement

Test separately for trial and paid subscriptions. Use a short-lived fixture expiry or update only synthetic fixture rows.

| Actor / operation | Active subscription | Expired or unpaid |
|---|---|---|
| Owner updates restaurant settings | Allowed | Denied |
| Owner updates or deletes orders | Allowed | Denied |
| Owner moderates reviews | Allowed | Denied |
| Owner manages coupons and delivery zones | Allowed | Denied |
| Owner manages loyalty settings | Allowed | Denied |
| Owner manages site issue records | Allowed | Denied |
| Owner deletes menu-media files through Storage API | Allowed | Denied |
| Owner creates/revokes staff invites | Allowed | Denied |
| Owner changes staff permissions | Allowed | Denied |
| Owner deletes menu, staff, branch, or offer records | Allowed | Denied |
| Staff reads permitted section | Allowed | Denied |
| Staff reads/updates permitted orders | Allowed | Denied |
| Owner reads subscription and requests renewal | Allowed | Allowed |
| Superadmin reviews/activates subscription | Allowed | Allowed |
| Public menu and public order submission | Allowed if published | Denied |

Confirm the trigger checks both OLD and NEW restaurant IDs on UPDATE so a row cannot be moved between tenants to bypass the guard.

## 4. Staff signup endpoint

Using synthetic invites only:

- Active trial: staff account signup succeeds.
- Active paid and paid: staff account signup succeeds.
- Expired trial: rejected before Auth user creation.
- Expired paid subscription: rejected before Auth user creation.
- Unpaid paid-plan request: rejected before Auth user creation.
- Revoked, used, or expired invite: existing rejection behavior remains unchanged.
- Production origin and legacy origin receive CORS headers; unapproved origins do not.

## 5. Web Push CORS

Send only preflight and public-key GET requests; do not subscribe a real user or send a notification.

- OPTIONS from `https://ameer-restaurants-menu-test.pages.dev`: allow-origin matches the request origin.
- GET from the same origin: readable JSON response with VAPID public-key configuration state.
- OPTIONS from `https://ameerapp500-star.github.io`: legacy origin remains allowed.
- OPTIONS from an unapproved origin: no Access-Control-Allow-Origin header and request rejected.
- Existing authorization, owner/superadmin checks, hook verification, and subscription storage behavior remain unchanged.

## 6. Regression checks

- Existing owner and superadmin access rules remain unchanged while subscriptions are active.
- Existing staff section permissions and branch scoping remain unchanged while subscriptions are active.
- Public review submission still inserts an unapproved review while the restaurant is publicly active.
- Public menu review display continues to work through the safe RPC.
- Subscription renewal requests remain available after expiry.
- No schema or data mutation is performed in the production project during these tests.

## Release gates

This branch is ready for review only when:

1. The migration and SQL assertions pass on a disposable database.
2. Both-tenant review isolation is demonstrated.
3. Expired-trial and expired-paid writes are denied.
4. Renewal and superadmin flows remain functional.
5. Staff signup and Web Push CORS tests pass.
6. Existing automated repository checks pass.

Merging, applying the migration, deploying Edge Functions, and publishing to production are separate approvals and are not implied by passing these tests.
