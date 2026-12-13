# XIPHOS Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **Identity & PII Isolation**: `/users/{userId}` stores operator PII (`email`, `displayName`) and RBAC `role`. Only the owner (`request.auth.uid == userId`) or a verified Administrator (`isAdmin()`) may read it.
2. **No Self-Assigned Privilege Escalation**: On `/users/{userId}` creation, `role` MUST be `'Viewer'` unless the caller is the verified bootstrapped admin email (`sunilgoyal8769@gmail.com` with `email_verified == true`). Only `isAdmin()` may modify `role` on update.
3. **Strict Ownership & Query Enforcement**: Every `threats`, `incidents`, `assets`, `notifications`, `auditLogs`, and `settings` document is strictly scoped by `ownerId == request.auth.uid`. Every `allow list` rule evaluates `resource.data.ownerId == request.auth.uid || isAdmin()`.
4. **Temporal & Immutability Integrity**: `createdAt` must equal `request.time` on create and remain immutable on update; `updatedAt` must equal `request.time` on update. `ownerId` is immortal after creation.
5. **Terminal Incident Locking**: Once an incident reaches `'Resolved'` or `'False Positive'`, non-admin updates are denied.
6. **Audit Log Immutability**: `/auditLogs/{logId}` is append-only (`allow update, delete: if false;`).

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Self-Assigned Admin on Signup**: Create `/users/u1` with `{ role: "Administrator" }` by unverified or non-bootstrap user.
2. **Role Escalation Update**: Update `/users/u1` modifying `role` from `"Viewer"` to `"Administrator"` by owner.
3. **Email Spoofing Admin Bypass**: Access `/admins/u1` with `email == "sunilgoyal8769@gmail.com"` but `email_verified == false`.
4. **PII Cross-User Read**: Authenticated user `u2` calling `get` on `/users/u1`.
5. **Shadow Ghost Field Injection**: Create `/threats/t1` with extra key `isVerified: true`.
6. **Identity Spoofing on Create**: User `u2` creating `/threats/t2` with `ownerId: "u1"`.
7. **ID Poisoning Attack**: Create `/threats/<200-char-junk-id>` violating `isValidId()`.
8. **Backdated Timestamp Forge**: Create `/incidents/i1` with client-supplied `createdAt != request.time`.
9. **Terminal State Bypass**: Non-admin updating `/incidents/i1` whose existing status is `"Resolved"`.
10. **Value Poisoning on Allowed Key**: Update `/incidents/i1` changing `status` to `"InvalidEnum"` or 1MB string.
11. **Unbounded Array DoS**: Update `/incidents/i1` injecting `notes` array of size > 20.
12. **Audit Log Tampering**: Owner attempting to `update` or `delete` `/auditLogs/log1`.
