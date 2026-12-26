# Migration review: 0001 revision 4, 0002 revision 3 (before first execution)

**STATUS: NOT EXECUTED.** This review is static. No Supabase project exists yet, and no PostgreSQL instance was used. Every behaviour below must be confirmed by the tests in `SETUP.md` before it is relied on.

Run order: `0001_accounts_goals_tasks.sql`, then `0002_avatar_storage.sql`. Each runs once, as the migration owner, in its own transaction. A stopped pre-check leaves the database unchanged.

## 1. Earlier corrections (revision 4 and revision 2)
Summarised here for reference. Details are in the archive.
- Goals and tasks have explicit privileges. Clients cannot update ownership columns.
- The avatar bucket is forced private, with a pre-check that stops the migration if a public bucket holds content.
- The adult self-declaration can be withdrawn. Withdrawal also withdraws social participation in the same transaction.
- Two audit writers exist, each with explicit checks. No operation calls them yet.

## 2. Storage policy interaction (revision 3 of 0002)

### 2.1 Why this matters
Storage policies are combined with OR. A permissive policy grants access if **any** permissive policy grants it. The avatar policies in 0002 limit each user to their own folder. An existing permissive policy that grants `authenticated` users read access to `storage.objects` without a bucket limit would let any signed-in user read every avatar, whatever the new policies say. The same applies to a policy for `anon` or `public`, and to a policy that grants insert, update or delete.

### 2.2 What the pre-check examines
For the bucket `avatars` and for all of `storage.objects`:
- **Row level security.** It must be enabled on `storage.objects`. If it is disabled, no policy is enforced and the migration stops.
- **Every permissive policy** whose roles include `public`, `anon` or `authenticated`, for any command (`ALL`, `SELECT`, `INSERT`, `UPDATE`, `DELETE`). The policies named `avatars_*_own` are excluded, so reruns behave predictably.
- **Restrictive policies** are not examined. They can only narrow access.
- **Policies that name only other roles** (for example `service_role`) are not examined. Client requests do not use them.

### 2.3 Classification
Each policy's `USING` and `WITH CHECK` expressions are classified:

| Class | Meaning | Effect |
|---|---|---|
| `UNRESTRICTED` | The expression is empty or `true`. It grants every object in every bucket. | **Stops migration.** |
| `MENTIONS_AVATARS` | The expression refers to the `avatars` bucket, so it may grant access by its own rule. | **Stops migration.** |
| `UNRESOLVED` | No bucket is named, or the expression contains `or`, so access cannot be bounded. | **Stops migration.** |
| `OTHER_BUCKET` | The expression names one bucket other than `avatars`, with no `or`. It cannot reach avatar objects. | Passes, and is listed in the notice. |
| (reviewed, allowlisted) | A name listed in the migration's review list, after a person has read it. | Passes, and is listed. |

The classifier is conservative. It does not evaluate functions, sub-selects or policy logic. An expression it cannot show to be bucket-limited is blocked. An allowlisted entry must be added by a person after reading the full expression.

### 2.4 What happens when a policy is found
The migration stops with an error that lists each blocking policy by name, command and class. Nothing changes, because the run is one transaction. The owner then reviews each policy and decides one of:
1. **Keep it, and record why it does not reach avatars.** Add its name to the review list in migration 0002, and record the reasoning in this document.
2. **Narrow it.** Edit the policy in the Supabase dashboard or with a separate, reviewed migration, so that it is bucket-limited. Then rerun.
3. **Remove it.** Only if nothing depends on it. This is a deliberate decision, not a default, so the migration never removes unrelated policies.

Policies are never changed silently. Only the four `avatars_*_own` policies are created or dropped.

### 2.5 Verification procedure (before the run)
1. Run `docs/storage_policy_inventory.sql` in the Supabase SQL editor. It is read-only.
2. Confirm that RLS is enabled on `storage.objects`.
3. For each row, check the classification against the expression. Record the decision for any row that is not `OTHER_BUCKET`.
4. If the pre-check passes, record the list of policies in this section, with the date and the person who reviewed them.
5. Run the migration. Then run tests T27 to T32 in `SETUP.md`.

### 2.6 Recorded review
*To be completed by the owner before the first run.* For each policy listed by the inventory: name, command, roles, classification, decision, and reviewer. The current expectation for a fresh project is an empty list. Any policy present is a deliberate decision.

### 2.7 Limits of this check (known and documented)
- **Not a proof.** The pre-check is a conservative rule set over expression text. It does not prove that a policy is safe. It refuses anything it cannot show to be bucket-limited.
- **Policy edits after the run.** The review list is checked once. A policy that is later edited or added by someone else is not checked again by this migration. This is why the verification procedure is also a test (T32), and why any change to storage policies should go through a reviewed migration.
- **Functions in expressions.** A policy whose expression calls a function is classified by its text only. A function could return broader access than the text suggests. Such a policy is blocked unless it is bucket-limited to another bucket and has no `or`.
- **Other storage tables.** `storage.buckets` and other tables have their own policies. They are not examined here. Bucket visibility is enforced by the bucket's `public` flag, which the migration sets.
- **Service role.** The service role bypasses row level security. Server functions that use it can read and change any object. This is controlled by code review, not by policy.
- **Existing signed URLs and CDN caches.** A public-to-private change does not revoke cached copies. The pre-check stops the migration when a public bucket holds content.
- **Upload contents.** The policies check the folder path. They do not inspect file contents. Size and MIME type limits come from the bucket settings. The server must also validate uploads.

## 3. Static checks performed (not execution)
- Both files: dollar-quoted bodies and parentheses balance, and each file runs in one transaction.
- Migration 0001: every function sets `search_path = ''`; every function body uses schema-qualified table names; every function has explicit privilege handling; every table with RLS has explicit grants; no client role holds `truncate`, `references` or `trigger`; no social table exists; no client write policy exists on consent or audit tables.
- Migration 0002: the classifier logic was run in a test harness against 16 representative expressions. Each case that should block does block, and only `OTHER_BUCKET` passes without review. The harness is not PostgreSQL. The SQL must be run to confirm it.
- Migration 0002: the bucket write forces `public = false`; the four owned policies are dropped and recreated; the post-check counts that exactly four owned policies exist, for `authenticated` only.

## 4. Security definer functions and search paths (migration 0001)
| Function | Definer | Client-callable | Ownership enforcement |
|---|---|---|---|
| `record_consent` | yes | yes | Subject taken from `auth.uid()`. |
| `confirm_adult_self_declaration` | yes | yes | Same. |
| `withdraw_adult_self_declaration` | yes | yes | Same. Refuses when no declaration is on record. |
| `record_admin_audit` | yes | yes (admin, MFA) | Admin and `aal2` check. Actor from session. |
| `record_service_audit` | yes | no (service role) | Actor must hold the admin role. |
| `handle_new_user` | yes | no (trigger) | New account's id. |
| `is_evolve_admin`, `current_subject_key`, `is_social_participation_active` | no | yes | Caller's own state only. |
| `set_updated_at`, `validate_profile_timezone`, `reject_history_change` | no | no (trigger) | Not callable. |

## 5. Ownership, foreign keys, triggers, compatibility
- **Ownership.** RLS: owners only. Insert policies require the new owner to be the caller. Clients cannot update `id`, `user_id` or `created_at` on goals and tasks. The composite foreign key prevents a task pointing at another user's goal.
- **Foreign keys.** Account deletion cascades to personal rows. Deleting a goal sets `goal_id` to null on its tasks (PostgreSQL 15 column-list form). Consent and audit tables have no foreign keys, by design.
- **Triggers.** `reject_history_change` blocks update, delete and truncate on history tables for every role. `on_auth_user_created` runs for every new account; its failure would block that registration (tested by T21).
- **PostgreSQL 15.** Required for `security_invoker` views and the column-list `ON DELETE SET NULL`.
- **Supabase.** Requires the roles `anon`, `authenticated` and `service_role`; `auth.users.raw_app_meta_data`; the `auth.jwt()` claims `app_metadata` and `aal`; and the `storage.buckets` and `storage.objects` structures. Each must be confirmed on the project.
- **Default privileges.** Explicit revokes override Supabase's default grants for these objects. Future migrations that create objects in `public` must revoke `PUBLIC` execute explicitly.

## 6. Findings
| ID | Finding | Severity | Status |
|---|---|---|---|
| R5-1 | An existing permissive policy for `authenticated`, `anon` or `public` could override the owner-folder rules for avatars. | High | Fixed: pre-check classifies and stops. T27, T28, T32. |
| R5-2 | RLS disabled on `storage.objects` would make all policies moot. | High | Fixed: pre-check stops if disabled. T27. |
| R5-3 | Reviewed policies cannot be protected from later edits. | Medium | Open: documented. Verified by T32 and by process. |
| R5-4 | The classifier is text-based and conservative. | Medium | Documented limit (section 2.7). |
| R5-5 | Service role bypasses RLS. | Medium | Open: code review. |
| R5-6 | Public-to-private change leaves CDN caches and existing links. | Medium | Documented. Pre-check stops when a public bucket has content. |
| R5-7 | File contents are not inspected by policy. | Low | Documented. Server must validate uploads. |
| R5-8 | Retention purge procedure for history tables is not written. | Medium | Open. |
| R5-9 | No tamper evidence on history tables. | Low | Open. Later. |
| R5-10 | Storage deletion on account removal (open item S10). | Medium | Open. |
| R5-11 | Audit writer for the service role cannot check MFA. | Medium | Open: the server function must verify the session. |

## 7. Tests
- **T1 to T26:** see `SETUP.md`.
- **T27 to T32:** storage pre-check, inventory, and post-run isolation. T27 must run in a disposable project only.

## 8. Not verified
Everything in this document, including the classifier, the RLS behaviour of storage policies, and the storage isolation tests. Execution against a Supabase project is required.
