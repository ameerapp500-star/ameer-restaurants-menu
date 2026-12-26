# Restaurant deletion and usage cleanup

## Tenant-owned usage

- `restaurant_stats` and `restaurant_monthly_analytics` reference `restaurants(id)` with `ON DELETE CASCADE`.
- `private.public_analytics_dedup` also cascades with its restaurant, so deleted tenants do not remain in the platform's internal visit or menu-view counters.
- The super-admin storage report builds per-restaurant rows from the current `restaurants` table. Media objects that no longer map to a restaurant are exposed separately as `unassigned_media_bytes` instead of being silently attributed to another tenant.

## Storage cleanup

The permanent-delete Edge Function enumerates the restaurant's complete `menu-media/restaurants/<slug>` prefix, deletes the database tenant through the protected RPC, then retries storage removal and re-lists the prefix to verify the result. Its response distinguishes database deletion from complete cleanup with `storage_cleanup_verified`, `storage_files_remaining`, and `cleanup_complete`.

If storage removal cannot be verified, the dashboard warns the administrator and the remaining files stay visible in the unassigned-media review metric. The system must not claim that storage usage has been freed until the objects are actually gone.

## Provider-wide historical metrics

Cloudflare account/host bandwidth, Supabase project egress, database size, and log-query ingestion are provider/project-level measurements. They cannot be reset or accurately subtracted per restaurant by deleting a tenant. The dashboard must keep these separate from tenant-owned internal metrics and must never present provider-wide historical usage as if it belonged only to currently active restaurants.

## Account behavior

Deleting one restaurant preserves an owner or staff account that still has relationships with another restaurant or a platform-admin role. An account is eligible for deletion only when the protected deletion RPC finds no remaining supported relationships.

## Separate restaurant data clearing

The super-admin dashboard provides a separate **تفريغ ذاكرة التخزين** action. When started from a restaurant card, it loads every restaurant owned by the same owner account and asks the administrator to choose the exact restaurant before the final confirmation.

The protected `clear_restaurant_data_for_super_admin(uuid)` RPC removes only that tenant's menu, orders, reviews, branches, staff memberships and invitations, subscriptions and subscription requests, coupons, delivery zones, offers, loyalty data, issue reports, push subscriptions, application records for its slug, analytics, deduplication/rate-limit rows, and related media under `menu-media/restaurants/<slug>`.

The restaurant row remains registered but is unpublished; the owner Auth account, staff Auth identities, and all other restaurants remain untouched. Staff memberships and restaurant-scoped push subscriptions are removed. Subscription/payment state for the selected restaurant is cleared and must be set up again before reopening it. Storage cleanup is re-listed and verified; the UI reports any remaining files rather than claiming full completion.

This action is distinct from temporary suspension and permanent restaurant deletion. It is not run against production as part of this pull request.
