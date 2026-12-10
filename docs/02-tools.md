# AOBH tool surface (86 tools)

Generated from `aobh/tools/tools.json` v1.1.0 — the source of truth.
all registered groups; every tool keeps the JSON Schema of the proven implementation it wraps.
Folded tools are listed at the bottom.

## agents (4)

| Tool | Summary | Required args |
|---|---|---|
| `pipeline_next` | Agent pipeline scheduler: assign the next ready queue task to its owning pipeline agent (Mission Controller -> Recon -> Analysis -> Hypothesis -> Pri… | — |
| `pipeline_advance` | Complete the current agent's stage on a task and record the structured handoff to the next stage — or route work BACK to an earlier agent (verdict=re… | task_id |
| `pipeline_status` | Agent-by-agent workload (assigned/running/done/parked), the tasks held at REVIEWING with their missing acceptance evidence, the tasks parked WAITING_… | — |
| `pipeline_recover` | Restart/crash recovery for the agent layer: requeue stale running tasks within attempt bounds, resolve expired external waits, surface REVIEWING task… | — |

## atap (8)

| Tool | Summary | Required args |
|---|---|---|
| `atap_policy_check` | Determine whether autonomous test-account provisioning is permitted for the target. | — |
| `atap_create_account` | Create a test account on an in-scope target: generates credentials (username, strong random password, strategy-appropriate email), submits the signup… | target, authorization_reference |
| `atap_verify_account` | Complete email verification for a provisioned account: waits for the confirmation mail (catcher or IMAP strategy), extracts the verification link, cl… | account_id |
| `atap_login` | Authenticate a provisioned account through the Burp bridge and capture the session (Set-Cookie pairs and/or bearer/JWT token from the response) into … | account_id |
| `atap_get_session` | Return ready-to-use session material for an account (Cookie header string, Authorization bearer) so hunting tools (send_http_request / modify_and_res… | account_id |
| `atap_account_health` | Maintenance: validate an account's session still works (authenticated GET through the bridge); on 401/403 optionally re-login once and re-check. | — |
| `atap_list_accounts` | List every provisioned test account with lifecycle status (planned → created → awaiting_verification → verified → active → expired → locked → human_a… | — |
| `atap_cleanup` | End-of-engagement lifecycle management (checkpoint A-3): attempt authenticated self-service deletion/deactivation for each account through the bridge… | — |

## burp_bridge (15)

| Tool | Summary | Required args |
|---|---|---|
| `get_proxy_history` | Reads Burp Proxy HTTP history — everything that passed through the proxy (the human's browsing plus agent traffic routed through it). | — |
| `get_site_map` | Reads Burp's site map: every request/response Burp has seen for a host tree, across ALL tools (Proxy, Repeater, scanner, extension traffic added via … | — |
| `search_history` | Regex search across Proxy history AND the agent's own request log (requests and responses). | pattern |
| `extract_parameters` | Enumerates every parameter of a request — query, body form fields, JSON properties (nested, with paths), cookies, multipart attributes, XML — with ty… | source |
| `send_http_request` | Sends a fully controlled HTTP request through Burp's HTTP stack (uses Burp's upstream proxy/TLS configuration; traffic is recorded, annotated and opt… | note |
| `modify_and_resend_request` | The workhorse of differential testing: take an existing request (proxy history item, agent request, or raw), apply precise modifications — set/remove… | source, note |
| `get_response` | Fetches a stored request/response without re-sending anything: from the agent request log, proxy history, or the site map. | source |
| `create_repeater_tab` | Materializes a request as a named tab in Burp Repeater so the human can see, edit and replay it. | — |
| `get_scope` | Returns the current Burp scope plus the agent's authorized-target registry: every prefix authorized in scope. | — |
| `add_to_scope` | Adds a URL prefix to Burp's scope AND to the agent's authorization registry, with provenance (added_from = where the authorization for it came from). | url_prefix, added_from |
| `remove_from_scope` | Removes a prefix from Burp's scope (and, if requested, from the agent registry). | url_prefix |
| `run_simple_fuzz` | Bounded, single-threaded fuzzing in the Burp tradition: take a request template containing the {{FUZZ}} marker, substitute one payload per request, s… | request_template, note_prefix |
| `get_collaborator_payload` | Generates Burp Collaborator payload(s) — unique hostnames that record out-of-band interactions (DNS, HTTP, SMTP) from the target. | — |
| `poll_collaborator` | Polls Collaborator for interactions recorded against generated payloads. | — |
| `raise_issue` | Registers a VALIDATED finding as a real issue in Burp (site map issues list + extension log) with full evidence attached. | title, severity, confidence, url, description |

## captcha (3)

| Tool | Summary | Required args |
|---|---|---|
| `captcha_detect` | Detect and classify a CAPTCHA/challenge from a page: reCAPTCHA v2/v3, hCaptcha, Turnstile, GeeTest or custom — with the sitekey extracted and the san… | — |
| `captcha_solve` | Get a CAPTCHA token via a sanctioned strategy. | challenge |
| `captcha_test_bypass` | Test whether the TARGET actually validates CAPTCHA tokens server-side — not a solver. | url |

## daemon (4)

| Tool | Summary | Required args |
|---|---|---|
| `daemon_queue` | Layer 13 campaign queue: add/remove/list/clear targets. | — |
| `daemon_status` | Layer 13 readout: daemon pid liveness, kill-switch state, the priority-ordered queue, per-campaign cycles/state/last_result, today's budget spend and… | — |
| `daemon_start` | Start the detached unattended loop (python3 -m aobh. | — |
| `daemon_stop` | Stop unattended operations: writes the DAEMON_STOP kill switch (checked before every cycle) and SIGTERMs the running daemon. | — |

## identity (8)

| Tool | Summary | Required args |
|---|---|---|
| `identity_policy` | Platform Policy Registry: approve a platform for automated account work (operator action, requires an authorization_reference), list the pre-approved… | — |
| `identity_mailbox_connect` | Connect one Gmail identity via the OFFICIAL Google OAuth 2. | gmail_label, client_id, client_secret |
| `identity_mailbox_list` | List connected Gmail identities (redacted) with per-mailbox health: OK | REAUTH_REQUIRED (grant revoked/expired — reconnect) | ERROR (transient — ret… | — |
| `identity_mail_read` | Read a connected Gmail mailbox through the official API: list messages matching a query and return parsed forms (subject, from, date, extracted links… | gmail_label |
| `identity_account_request` | The Account & Identity Agent's autonomous workflow for one platform: policy gate (default-deny) -> registry reuse check (EXISTING beats registration;… | platform, mission_id |
| `identity_account_status` | Account Registry views: one account by id, or filter by platform/mission_id/gmail_label; full lifecycle status with the audit trail tail. | — |
| `identity_handoff` | Structured identity-to-agent handoff: emit the account reference (platform, identity, lifecycle state, session availability) into the pipeline's hand… | account_id |
| `identity_auth_url` | Step 1 of connecting a Gmail identity: generate the official Google OAuth 2. | client_id |

## mission_control (16)

| Tool | Summary | Required args |
|---|---|---|
| `mission_init` | Initialize the mission: registers target + authorization artifact, declares budgets (default 600 requests / 200 fuzz / 240 min / 2000 tool calls), se… | target, authorization_reference |
| `mission_status` | The dashboard — call it at every checkpoint and whenever unsure what to do next: mission state, budget verdict, queue counts + top ready tasks with p… | — |
| `mission_control` | Mission lifecycle operations: pause/resume, resolve_pause (operator only — lifts the hard pauses raised by scope_drift/target_down events), abort, en… | action |
| `task_enqueue` | Add work to the orchestrated queue: {type, title, priority 0-4, tier 0-3, deps [T-nn], params, hypothesis, max_attempts}. | tasks |
| `task_next` | The planner's hand: returns the highest-priority ready task (dependencies satisfied) with its playbook hint, claims it as running, and enforces the g… | — |
| `task_update` | Close the loop on a claimed task: done (with structured result — the queue unblocks dependents), failed (auto-requeued while attempts < max_attempts,… | task_id |
| `coverage_update` | Record a cell in the coverage matrix (endpoint × vulnerability class): states untested / in_progress / tested_clean / vulnerable / na. | endpoint, vuln_class, state |
| `coverage_gaps` | Ranked untested cells (class weight + endpoint weight: value flows and auth'd endpoints first, state-changing methods +1). | — |
| `event_emit` | Feed an observation to the trigger engine — this is how findings push work instead of the agent polling: collaborator_hit → priority-0 OOB investigat… | type |
| `memory_save` | Persist a target fact that must survive sessions: quirk (target behaves oddly — 'WAF blocks all references'), intel (structure: 'v2 API lacks rate li… | kind, text |
| `memory_search` | Recall target memory by free-text query, kind or tag — call at bootstrap (resume protocol §13. | — |
| `budget_status` | Budget governor readout: usage vs caps (requests, fuzz, tool calls, session minutes) with warn(≥80%) and exhausted(≥100%) flags, observed pace (reque… | — |
| `request_approval` | Create a human approval gate for a risky action (Tier-3 by policy: payloads reaching other users, blind-XSS to admins, race-condition tests, mass OOB… | title, action |
| `validate_finding` | The adversarial validator between 'candidate' and 'finding': scores the declared evidence (differential pair, OOB interaction, cold reproductions, se… | finding |
| `sequence_next` | Layer 11 sequence gate: returns the mission phase (0-bootstrap. | — |
| `closure_check` | The 7-condition closure gate: coverage complete, tamper ladder complete, OOB final poll, >=2 auth contexts, evidence refs, validator sign-off on high… | — |

## novelty (5)

| Tool | Summary | Required args |
|---|---|---|
| `class_matrix_status` | Layer 14 accounting over the 45-class matrix (25 mechanical / 14 heuristic / 6 hypothesis_only): per-class tested / n_a(justified) / untested against… | — |
| `anomaly_scan` | Layer 14 anomaly engine over recorded observations (explicit list, or classified tamper. | — |
| `hypothesis_propose` | Add a falsifiable hypothesis to the Layer 14 board: class_hint, target, a real rationale (required), probe_plan, tier. | class_hint, target, rationale |
| `hypothesis_next` | Claim the most tractable proposed hypothesis (tier rank, then age), move it to in_testing and return its probe plan for execution through the Layer 1… | — |
| `hypothesis_resolve` | Resolve a hypothesis: confirmed (evidence refs REQUIRED — then validate_finding, never a direct claim), rejected, or noise. | hypothesis_id, outcome |

## oob (2)

| Tool | Summary | Required args |
|---|---|---|
| `oob_register` | Register out-of-band payloads (Burp Collaborator via the bridge) with TTL + correlation bookkeeping in oob. | — |
| `oob_poll` | Poll registered OOB payloads and correlate interactions back to the probes that planted them; records polls in oob. | — |

## rag (4)

| Tool | Summary | Required args |
|---|---|---|
| `rag_query_reports` | Search the corpus of 15,000+ publicly disclosed HackerOne bug bounty reports (reddelexc/hackerone-reports) by free-text query with optional filters. | query |
| `rag_find_similar` | Given a description of YOUR target (tech stack, framework, surface, feature), find the most analogous disclosed HackerOne reports. | target_description |
| `rag_pattern_stats` | Aggregate statistics over the disclosed-report corpus: vulnerability-type heat map with count, median upvotes, paid share, average and max bounty, an… | — |
| `rag_playbook` | Build a playbook seed for a concrete hypothesis: retrieves the closest field-proven disclosed reports (min 2 upvotes), extracts the dominant vuln typ… | hypothesis |

## rev (5)

| Tool | Summary | Required args |
|---|---|---|
| `rev_asset_pull` | Layer 15 asset store: pull in-scope JS/CSS bundles through the bridge (scope-gated, annotated 'REV asset pull'), content-addressed under rev/assets/ … | urls |
| `rev_sourcemap_fetch` | Layer 15 source-map recovery: fetch + parse . | — |
| `rev_js_mine` | Layer 15 offline JS mining: endpoints, parameter names, masked secret candidates (report_only law — never used), client-side role gates, source-map r… | — |
| `rev_api_probe` | Layer 15 budgeted API-surface battery on one endpoint: OPTIONS method discovery, method walk (POST/PUT/PATCH/DELETE), malformed-body error elicitatio… | url |
| `rev_model` | Layer 15 app model readout: show (raw model), render (markdown readout with live-confirmation state), gaps (unconfirmed endpoints, unclassified ID sc… | — |

## tamper (4)

| Tool | Summary | Required args |
|---|---|---|
| `tamper_matrix_build` | Layer 12: classify every parameter of a request into tamper classes (identity / authz / value / state / type_confusion / hidden) and return the per-c… | — |
| `param_tamper_run` | Layer 12 tamper loop: capture a baseline, then walk the ladder for one param ONE VARIABLE PER PROBE (send via bridge, diff each response, classify th… | note |
| `res_diff` | Normalized field-level diff of two responses (baseline vs tampered or any pair): volatile fields stripped, lists sorted, per-field added/removed/chan… | source_a, source_b |
| `param_discover` | Hidden-parameter mining on a request: probes a candidate wordlist (debug, verbose, admin, internal, . | note |

## transport (2)

| Tool | Summary | Required args |
|---|---|---|
| `agent_transport_check` | Authorizes ONE agent-owned send BEFORE it happens (the bridge is optional, never a choke point): when Burp is down — or the task requires an agent-ow… | url |
| `agent_transport_log` | Records an agent-owned send AFTER it happens and bumps requests_sent, so agent transports and bridge sends share one honest budget ledger. | url |

## veteran (2)

| Tool | Summary | Required args |
|---|---|---|
| `veteran_prioritize` | Veteran scoring of a surface inventory [{url, params?, authenticated?, hints?}] into a ranked hit-list with reasons (money paths, ID-like params, aut… | surface |
| `playbook_lookup` | The 10-year-operator playbook entry for a feature type (payment, auth, sso, upload, admin, graphql, webhook, profile, search, export, messaging, api,… | feature |

## waf (4)

| Tool | Summary | Required args |
|---|---|---|
| `waf_fingerprint` | Classify the WAF/CDN in front of a target from one benign response: vendor (Cloudflare, Akamai, Imperva, F5, AWS WAF, ModSecurity, Sucuri, Fastly, . | — |
| `waf_probe` | Run the capped inert probe battery (single GETs, dummy param, non-executing payload strings — . | target |
| `waf_adapt` | Given a blocked request, produce a RANKED list of WAF-normalization transformations (UA normalization, IP-header tricks, X-Original-URL/X-Rewrite-URL… | request |
| `waf_test_bypass` | Apply selected transformations to a blocked request and send each variant through the bridge (annotated 'WAF bypass test [id]'), comparing against th… | request, transform_ids |

## Folded tools (capability preserved, not exposed separately)

- `task_list` → mission_status already summarizes the queue; engine.task_list stays public for tests
- `check_duplicates` → validate_finding already runs local dedup; validate_finding(dedup_only=true) returns just the verdict
- `notify_operator` → mission_control(action="notify", ...)
- `get_scanner_issues` → dropped from the bridge surface; scanner issues stay visible in Burp's UI
- `send_to_organizer` → dropped from the bridge surface; Organizer stays a manual Burp step
