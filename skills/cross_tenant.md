# Skill: cross-tenant authorization testing (org/workspace switching)

Required skill whenever an asset is multi-tenant — org, workspace, team, or
subdomain-per-customer switching exists anywhere in the product (the testing-phase
guidance and the closure gate point here). The pattern: one shared database, tenant
separation implemented as a `tenant_id` filter in the query, every tenant's tokens
signed with one global secret. When those three things hold, a valid token from
tenant A is frequently accepted verbatim in tenant B's context — and that is not a
medium information leak, it is full access to every customer on the platform.

Core loop: **TWO TENANTS YOU OWN → A-TOKEN-IN-A BASELINE → A-TOKEN-IN-B (switch call,
raw context swap, identifier swap) → OBSERVE (res_diff, assert on B's data) → VERDICT**.
Never test cross-tenant access against tenants you do not own — the two-account law
from the authenticated-testing doctrine applies double here: the bug grants access to
every customer, so every probe must land inside your own pair.

## 1. The two-tenant setup (before touching any endpoint)

`atap` provisions two canary identities in two separate orgs/workspaces you created:

1. **Both tenants belong to you.** Real tenants are off-limits for active probes;
   cross-tenant reads against a stranger's org are unauthorized access regardless of
   program scope. If creating a second org is paywalled or gated, that is a finding
   note, not a license to use someone else's.
2. **Same privilege level** in both (member in A, member in B) — a 200 from an admin
   token proves nothing about a member's reach.
3. **Seed B with data A could name**: one object whose content only B's tenant holds.
   The verdict asserts on that content, never on the status code.
4. Capture the full identifier set for both: org id, workspace id, subdomain, JWT
   `org`/`tid` claim, any `X-Tenant-*` header the app emits.

## 2. The matrix — every way to put A's identity in B's context

| # | Probe | Mechanism |
|---|---|---|
| 1 | **The switch call** | Replay the app's own org/workspace-switch request (`POST /orgs/{B}/switch`, `POST /sessions/tenant`, RPC `switchOrg`) with A's token and B's identifier |
| 2 | **Raw context swap** | Same endpoint A normally hits, but under B's context: subdomain, path prefix (`/o/{B}/...`), or tenant-scoped base URL — no switch call at all |
| 3 | **Identifier substitution** | `tenant_id`/`org_id`/`workspace_id` in query or body set to B's value, A's session |
| 4 | **Tenant-scoped headers** | `X-Tenant-Id`, `X-Org-Id`, `X-Workspace-Id` set to B |
| 5 | **JWT claim rewrite** | `org`/`tid`/`tenant` claim set to B, signature untouched (one global secret is the pre-condition being tested) |
| 6 | **Reverse direction** | B's token replayed in A's context — asymmetry means one direction is unenforced |

Probes 1 and 2 are the two-minute check that pays the mortgage: the switch call is the
app's own code path, so it is kept working, documented, and least likely to be covered
by the authorization middleware that guards "normal" endpoints.

## 3. The endpoint classes that pay (run the matrix on each)

- **Org/workspace switching** itself (probe 1) — the direct bypass.
- **Invitations** — invite/accept with identity↔tenant mismatch: A's user accepting
  B's invite, re-used or re-signed invite tokens, role in the invite body.
- **Password reset** — reset token issued in A's tenant context applied to B's user,
  and reset flows that resolve the user across tenant boundaries by email alone.
- **API keys** — key minted in A used against B's org endpoints; key-scope metadata
  (`org_id` in the key record) trusted from the request instead of the key.
- **Exports / reports / webhooks** — bulk paths: one 200 here leaks B's whole tenant,
  and they are commonly wired with service credentials that skip the per-request filter.
- **Search and admin panels** — filters accepting a tenant parameter, `/admin/{tenant}`
  prefixes that resolve authorization from the URL instead of the session.

## 4. Observation law

`res_diff` against A-in-A baseline, same as the tamper doctrine. A 200 is not access:
assert on the presence of **B's seeded content** in the response body (IDs, names, rows
only tenant B holds). Empty result sets, filtered lists, and generic error pages are
isolation working. Volatile fields normalized; cache variants named.

## 5. Verdicts

- A-token accepted in B's context **with B's data returned** = cross-tenant
  authorization bypass. Full access to every customer on the platform — report as
  CRITICAL with the platform-wide reach stated explicitly (that framing is what moves
  triage; a "missing tenant filter on one endpoint" framing invites medium).
- One endpoint, one direction = still CRITICAL (the filter is one `WHERE` clause away
  from being the platform's only separation), but scope the claim to what was proven.
- 403 with tenant-aware error = enforced; log the endpoint as a covered access-control
  cell, do not re-probe with noise.
- Token accepted but returns only A's own data = tenant resolved from the session, not
  the request — that is the app working correctly, note it as an FP seed.

## 6. False-positive list

1. **Switching is the product** — apps where tenants are workspaces the user is
   *meant* to belong to: membership must be checked, not the switch call itself.
2. **Public/shared resources** — content deliberately visible cross-tenant (docs,
   community spaces) is not a boundary.
3. **Global IDs with server-side scoping** — B's object id in A's session returning
   404/empty means the filter held; the substitution probe alone is not a finding.
4. **Cache poisoning look-alike** — a cached response from B's earlier request served
   to A; re-run cache-busted before calling it a bypass.
5. **Signed URLs** — a URL that embeds the tenant in a signature tests the signature,
   not the tenant filter; swap must keep the signature valid to count.
