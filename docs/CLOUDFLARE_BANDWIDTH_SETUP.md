# Cloudflare bandwidth analytics setup

The `cloudflare-bandwidth` Edge Function reads the current month's HTTP response bytes for `ameer-restaurants-menu-test.pages.dev` from the account-scoped Cloudflare Analytics SQL API.

## Required Supabase Edge Function secrets

Set these in Supabase Dashboard → Edge Functions → Secrets for project `ndthxabscezowspddxbn`:

- `CLOUDFLARE_ACCOUNT_ID`: the Cloudflare account ID.
- `CLOUDFLARE_ANALYTICS_API_TOKEN`: a Cloudflare API token scoped to **Account Analytics Read** for the AMEER account.

Do not put the token in GitHub, browser JavaScript, SQL migrations, or chat messages.

The function authenticates the caller with Supabase Auth and checks `is_super_admin()` before querying Cloudflare. Deploy with JWT verification enabled.

## Measurement note

Cloudflare's `events.httpRequests` dataset uses adaptive sampling. The dashboard labels the value as Cloudflare Analytics and explicitly notes that sampling may affect precision. This is a transfer metric, not a billable-usage statement or a monthly bandwidth quota. Cloudflare Pages does not publish a monthly static-bandwidth quota for this project.
