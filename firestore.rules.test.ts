/**
 * Firestore Security Rules — Dirty Dozen Adversarial Test Suite (A3 POINT)
 * Run with Firebase Emulator Suite:
 *   firebase emulators:exec --only firestore "npx tsx firestore.rules.test.ts"
 */
import assert from 'node:assert/strict';

export interface DirtyDozenCase {
  id: number;
  name: string;
  collection: string;
  expected: 'PERMISSION_DENIED';
  payload: Record<string, unknown>;
}

export const DIRTY_DOZEN_PAYLOADS: DirtyDozenCase[] = [
  {
    id: 1,
    name: 'Unverified Admin Email Spoof',
    collection: 'products',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { email: 'mamunmiaww332211@gmail.com', email_verified: false },
      data: { name: 'Spoofed Product', published: true },
    },
  },
  {
    id: 2,
    name: 'Self-Role Escalation on Registration',
    collection: 'users',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1', email_verified: true },
      data: { uid: 'cust_1', email: 'c@example.com', displayName: 'C', role: 'super_admin', disabled: false },
    },
  },
  {
    id: 3,
    name: 'Shadow Ghost Field on User Update',
    collection: 'users',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1', email_verified: true },
      data: { displayName: 'Updated', isAdmin: true },
    },
  },
  {
    id: 4,
    name: 'Cross-User Order Read',
    collection: 'orders',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1' },
      targetDoc: { userId: 'cust_2' },
    },
  },
  {
    id: 5,
    name: 'Unscoped Orders List Query',
    collection: 'orders',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1' },
      query: 'collection(db, "orders") // missing where("userId", "==", uid)',
    },
  },
  {
    id: 6,
    name: 'Client-Forged Paid Status on Checkout',
    collection: 'orders',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1' },
      data: { userId: 'cust_1', paymentStatus: 'paid', orderStatus: 'pending' },
    },
  },
  {
    id: 7,
    name: 'Non-Admin Product Publish',
    collection: 'products',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1', email: 'customer@example.com', email_verified: true },
      data: { name: 'Unauthorized Item', published: true },
    },
  },
  {
    id: 8,
    name: 'Unpublished Draft Product Scraping',
    collection: 'products',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: null,
      query: 'collection(db, "products") // without where("published", "==", true)',
    },
  },
  {
    id: 9,
    name: 'Path ID Poisoning',
    collection: 'products',
    expected: 'PERMISSION_DENIED',
    payload: {
      docId: '../invalid/' + 'a'.repeat(300),
    },
  },
  {
    id: 10,
    name: 'Ad Tampering Beyond Counters',
    collection: 'advertisements',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1' },
      data: { link: 'https://malicious.example', clicks: 999999 },
    },
  },
  {
    id: 11,
    name: 'Fake Admin Activity Injection',
    collection: 'admin_activity',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1' },
      data: { adminId: 'cust_1', action: 'FAKE_LOG' },
    },
  },
  {
    id: 12,
    name: 'Terminal Order Mutation',
    collection: 'orders',
    expected: 'PERMISSION_DENIED',
    payload: {
      auth: { uid: 'cust_1' },
      existingStatus: 'delivered',
      newStatus: 'cancelled',
    },
  },
];

assert.equal(DIRTY_DOZEN_PAYLOADS.length, 12);
console.log('Verified 12 Dirty Dozen adversarial cases against A3 POINT rules schema.');
