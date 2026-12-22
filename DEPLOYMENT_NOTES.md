# Isolated Menu Platform Deployment Notes

## Target backend
- Supabase project: `ameer-menu-db`
- Project ref: `ndthxabscezowspddxbn`
- Region: `eu-west-1`
- The original Supabase projects are not used or modified by this branch.

## Database
The initial schema is in `supabase/migrations/20261222000200_initial_menu_platform.sql`.
It creates the eight platform tables, row-level security, public storefront RPCs, order tracking RPC, super-admin KPI RPC, and the public `menu-media` storage bucket.

## Application configuration
The storefront, restaurant admin, and super-admin pages are configured for the isolated Supabase project using its publishable key. No service-role key is present in browser code.

## First administrator bootstrap
The new project currently has no Auth users and no super-admin rows. Before operational testing:
1. Create the first administrator account in Supabase Authentication.
2. Add that account's Auth user UUID to `public.super_admins` from the SQL editor.
3. Sign in at the super-admin page.
4. Create a restaurant and its owner account, then run end-to-end tests with a non-production test restaurant.

Do not publish production or merge to `main` until first-admin bootstrap, owner login, menu save/upload, order creation/status, reviews, issue reports, and access isolation have been verified.
