# Evoria Perfume — Security Specification & Threat Model

## 1. Data Invariants
1. **PII Isolation**: Customer full name, phone number, WhatsApp number, city, street address, delivery notes, and admin notes reside exclusively in `/orders/{orderId}` and `/order_items/{itemId}`. Neither collection can be read or listed by unauthenticated visitors or non-admin users.
2. **Initial State Integrity**: Guest checkout creations on `/orders/{orderId}` and `/order_tracking/{trackingKey}` MUST enforce `status == 'new_order'`, `paymentMethod == 'cod'`, `adminNotes == ''`, and server timestamps (`createdAt == request.time`, `updatedAt == request.time`).
3. **Admin-Only State Transitions**: Only verified, authorized admins (`isAdmin()`) may read `/orders`, read `/order_items`, update order statuses, add `adminNotes`, or cancel orders.
4. **Atomic Order + Item + Tracking Creation**: Every `/order_items/{itemId}` and `/order_tracking/{trackingKey}` created during checkout MUST reference an order document created atomically in the same batch (`existsAfter(/databases/$(database)/documents/orders/$(orderId))`).
5. **Non-Enumerable Tracking**: `/order_tracking/{trackingKey}` strictly forbids `list` queries (`allow list: if false;`) and stores zero PII. Only exact `get` lookups matching `EVO-XXXXXX_01XXXXXXXXX` are permitted.
6. **Privilege Escalation Prevention**: Users cannot self-assign `admin` roles in `/admin_users/{uid}` or spoof unverified email addresses (`request.auth.token.email_verified == true` required).

## 2. The "Dirty Dozen" Attack Payloads (Must All Return `PERMISSION_DENIED`)
1. **Unauthenticated Order List Scrape**: `getDocs(collection(db, 'orders'))` without admin auth -> `PERMISSION_DENIED`.
2. **Customer Reading Another Customer's Order**: `getDoc(doc(db, 'orders', 'ord_123'))` as unauthenticated user or non-admin signed-in user -> `PERMISSION_DENIED`.
3. **Customer Updating Order Status**: `updateDoc(doc(db, 'orders', 'ord_123'), { status: 'delivered' })` by non-admin -> `PERMISSION_DENIED`.
4. **Customer Cancelling Order Directly**: `updateDoc(doc(db, 'orders', 'ord_123'), { status: 'cancelled' })` by non-admin -> `PERMISSION_DENIED`.
5. **Checkout Status Spoofing**: Creating `/orders/ord_spoof` with `status: 'confirmed'` or `status: 'delivered'` -> `PERMISSION_DENIED`.
6. **Shadow Field Injection on Order**: Creating `/orders/ord_shadow` with extra key `isAdminApproved: true` -> `PERMISSION_DENIED`.
7. **Timestamp Forgery on Order**: Creating `/orders/ord_time` with client-supplied `createdAt` instead of `request.time` -> `PERMISSION_DENIED`.
8. **Orphan Order Item Creation**: Creating `/order_items/item_orphan` referencing a non-existent `orderId` -> `PERMISSION_DENIED`.
9. **Tracking Collection Scrape**: `getDocs(collection(db, 'order_tracking'))` -> `PERMISSION_DENIED`.
10. **Tracking Tampering**: Non-admin attempting `updateDoc(doc(db, 'order_tracking', 'EVO-1_01110800411'), { status: 'shipped' })` -> `PERMISSION_DENIED`.
11. **Self-Assigned Admin Escalation**: Non-admin user creating `/admin_users/{uid}` with `role: 'admin'` -> `PERMISSION_DENIED`.
12. **Unverified Admin Email Spoof / Product Tampering**: Signed-in user with `email_verified: false` or non-admin attempting `setDoc(doc(db, 'products', 'ev-m-01'), { price: 1 })` -> `PERMISSION_DENIED`.
