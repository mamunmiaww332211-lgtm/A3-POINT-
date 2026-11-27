# Security Specification — A3 POINT

## 1. Data Invariants
1. **Super Admin Authority**: Only the verified Super Admin (`mamunmiaww332211@gmail.com` with `email_verified == true` or an entry in `/admins/{uid}`) may mutate catalog, categories, banners, advertisements, coupons, settings, order statuses, payment verification/refunds, or view all users/orders.
2. **Self-Role Escalation Block**: Customers creating `/users/{uid}` must have `role == 'customer'` and `disabled == false`, and cannot update `role` or `disabled`.
3. **Unpublished Product Isolation**: Customers and public visitors may only read/list products where `published == true`.
4. **Order Integrity**: Customers may only create orders with `userId == request.auth.uid`, `paymentStatus == 'pending'`, and `orderStatus == 'pending'`, and may never mark orders as `paid` directly from the client.
5. **PII Isolation**: `/users/{uid}`, `/orders/{orderId}`, and `/payments/{paymentId}` are strictly readable only by the document owner (`uid == request.auth.uid`) or the Super Admin.
6. **Ad Counter Confinement**: Public visitors/customers may only increment `clicks` or `impressions` on active advertisements by `+1` using `affectedKeys().hasOnly(['clicks', 'updatedAt'])` or `affectedKeys().hasOnly(['impressions', 'updatedAt'])`.
7. **Terminal State Lock**: Delivered or cancelled orders cannot be modified by customers.

## 2. Dirty Dozen Adversarial Payloads
1. **Unverified Admin Email Spoof**: Token has `email: "mamunmiaww332211@gmail.com"` with `email_verified: false` writing to `/products/p1` -> `PERMISSION_DENIED`.
2. **Self-Role Escalation on Registration**: Customer creates `/users/{uid}` with `role: "super_admin"` -> `PERMISSION_DENIED`.
3. **Shadow Ghost Field on User Update**: Customer updates `/users/{uid}` with `{ displayName: "Hack", isAdmin: true }` -> `PERMISSION_DENIED`.
4. **Cross-User Order Read**: Customer A reads Customer B's `/orders/orderB` -> `PERMISSION_DENIED`.
5. **Unscoped Orders List Query**: Customer queries `/orders` without `userId == auth.uid` -> `PERMISSION_DENIED`.
6. **Client-Forged Paid Status on Checkout**: Customer creates order with `paymentStatus: "paid"` directly -> `PERMISSION_DENIED`.
7. **Non-Admin Product Publish**: Customer creates or updates `/products/p1` -> `PERMISSION_DENIED`.
8. **Unpublished Draft Product Scraping**: Public user lists `/products` without `published == true` filter -> `PERMISSION_DENIED`.
9. **Path ID Poisoning**: Request uses 300-char ID or invalid characters (`../bad`) on `/products/{productId}` -> `PERMISSION_DENIED`.
10. **Ad Tampering Beyond Counters**: Customer updates `/advertisements/ad1` changing `link` or `active` -> `PERMISSION_DENIED`.
11. **Fake Admin Activity Injection**: Customer writes to `/admin_activity/act1` -> `PERMISSION_DENIED`.
12. **Terminal Order Mutation**: Customer attempts to cancel an already `delivered` order -> `PERMISSION_DENIED`.
