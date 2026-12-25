# Cloudflare Pages isolated preview setup

This repository is a plain static HTML application. It does not require npm, Vite, or a compilation step.

## Use these settings only when creating a separate Cloudflare Pages project

- Git repository: `ameerapp500-star/ameer-restaurants-menu`
- Production branch for the separate preview project: `hosting-trial-cloudflare-isolated-2026-12-25`
- Root directory: `/` (repository root)
- Framework preset: `None`
- Build command: leave blank (or use `exit 0` if the dashboard requires a command)
- Build output directory: `cloudflare-site`

The `cloudflare-site/` directory contains only the public website files needed by the static host:
- `index.html`, `admin.html`, `superadmin.html`, `apply.html`, `register.html`
- `sw.js` and the two web manifests
- public `assets/` files

Supabase SQL migrations, Edge Function source, audit documents, and GitHub workflow files are deliberately outside the publish directory.

## Safety boundaries

- This is a separate preview project, not a change to the existing production website.
- Do not select the existing production Cloudflare project.
- Do not change DNS, custom domains, Supabase settings, Auth redirect URLs, Edge Functions, or live database migrations as part of initial preview setup.
- Do not merge this branch into `main`.
- Before any live integration change, verify the preview URL and obtain the owner's explicit approval.

## Supabase / staff signup note

The isolated branch contains a code change that reads `STAFF_SIGNUP_ALLOWED_ORIGINS` for the staff-signup Edge Function, with the existing GitHub Pages origin as fallback. The function has not been deployed and no live environment variable has been changed. Staff signup on the new host will not be considered verified until the function's allowed origin is configured and the function is deliberately deployed with approval.
