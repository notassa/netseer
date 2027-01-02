# NetSeer security audit — OWASP Top 10:2025

**2027-01-02 UTC · Source baseline `a36fadfac070433700aaf99b9f8c6597539e0127`**

Fix upload cleanup first (A10-1). A failed upload can remove captures from an existing analysis. Fix deletion and reset recovery before relying on those operations (A10-2). Restrict first setup and require HTTPS before remote dashboard access (A07-1, A04-1).

## Scope and evidence

Reviewed the FastAPI routes, roles, CSRF and sessions, Jinja and browser rendering, SQLite and file storage, capture and background jobs, updater inputs, local and cloud integrations, and checked-in deployment files. Reviewed installed dependency metadata and selected host file modes and listeners. The worktree already had a wording edit in `netseer/web/templates/ai.html`. The audit used that worktree. Runtime checks used synthetic fixtures or read-only metadata. Proxy and firewall policy, running service behavior, backup permissions, installed unit contents, and external reachability remain unverified. [OWASP Top 10:2025](https://top10.owasp.org/2025/)

**Priority.** P1 means fix before the next shared deployment or before using the affected operation with important data. P2 means schedule a focused hardening change. P3 means resolve a policy or evidence gap. **Evidence.** “Code” means the behavior follows from source. “Host” means observed metadata. “Advisory” means an installed version matches a published advisory. “Conditional” means impact depends on configuration, role policy, or reachable inputs. Checks below are acceptance criteria for fixes using temporary data, mocked providers and stubbed privileged commands.

| OWASP category | Finding IDs | Main issue |
|---|---|---|
| [A01 Broken Access Control](https://top10.owasp.org/2025/A01_2025-Broken_Access_Control/) | A01-1, A01-2 | Signed-in mutations need a clear policy. Analysis selection needs a safe redirect. |
| [A02 Security Misconfiguration](https://top10.owasp.org/2025/A02_2025-Security_Misconfiguration/) | A02-1, A02-2 | Browser security headers and capture helper isolation. |
| [A03 Software Supply Chain Failures](https://top10.owasp.org/2025/A03_2025-Software_Supply_Chain_Failures/) | A03-1, A03-2 | Two installed Python advisories and incomplete reproducibility. |
| [A04 Cryptographic Failures](https://top10.owasp.org/2025/A04_2025-Cryptographic_Failures/) | A04-1, A04-2 | Plain HTTP launcher and overly broad file modes. |
| [A05 Injection](https://top10.owasp.org/2025/A05_2025-Injection/) | A05-1 | Reviewed controls are present. Browser and export regression coverage should protect the remaining context-sensitive sinks. |
| [A06 Insecure Design](https://top10.owasp.org/2025/A06_2025-Insecure_Design/) | A06-1, A06-2 | Signed-in background work and capture processing need resource budgets. |
| [A07 Authentication Failures](https://top10.owasp.org/2025/A07_2025-Authentication_Failures/) | A07-1, A07-2 | First reachable setup visitor can claim admin. Login admission has per-username limits only. |
| [A08 Software or Data Integrity Failures](https://top10.owasp.org/2025/A08_2025-Software_or_Data_Integrity_Failures/) | A08-1, A08-2 | Mutable update inputs and unverified provenance of imported evidence. |
| [A09 Security Logging and Alerting Failures](https://top10.owasp.org/2025/A09_2025-Security_Logging_and_Alerting_Failures/) | A09-1, A09-2 | Missing security signals and audit history in the application’s deletion boundary. |
| [A10 Mishandling of Exceptional Conditions](https://top10.owasp.org/2025/A10_2025-Mishandling_of_Exceptional_Conditions/) | A10-1, A10-2, A10-3 | Upload failure can delete data, wipe can leave files or jobs behind, malformed input and hung tools need bounded outcomes. |

## A01 — Broken Access Control

### A01-1 · P2 · Code and policy mismatch · User can change shared state

`docs/CONCEPTS.md:185-189` defines User as view-only. Analysis rename deliberately allows User under A13. Case review writes the shared status and note. AI start/stop changes shared job state, and TI lookup can spend provider quota. Authentication and CSRF exist on these paths. Shared read access to analysis IDs fits the current two-account model. [CONCEPTS A9 and A13](../docs/CONCEPTS.md#L185-L240), [rename](../netseer/src/api/routers/network.py#L181-L191), [review](../netseer/src/api/routers/cases.py#L358-L383), [AI routes](../netseer/src/api/routers/ai.py#L163-L185), [TI route](../netseer/src/api/routers/devices.py#L280-L287)

**Fix.** Owner decides which shared mutations User may perform. Encode that matrix with `require_user` and `require_admin` at the routes, then align UI controls and A9/A13. Preserve personal theme and analysis selection. Put permitted AI/TI work behind A06-1 admission controls.

**Accept.** Table-driven tests cover unauthenticated, User and Admin requests, valid and missing CSRF, and unchanged DB/job state on denial. Cover both job start and stop. Existing RBAC tests cover selected admin paths. [Auth tests](../netseer/tests/test_auth.py#L97-L110)

### A01-2 · P2 · Code · Analysis selection accepts noncanonical redirect targets

`select_analysis` accepts a caller-controlled `next` by looking at its slash prefix. URL normalization in HTTP(S) browsers can interpret backslashes as separators, so the prefix check does not guarantee a same-origin redirect. The route requires a session and CSRF. [Redirect source](../netseer/src/api/routers/network.py#L169-L178), [WHATWG URL parsing](https://url.spec.whatwg.org/#url-parsing)

**Fix.** Restrict the destination to known dashboard paths. Preserve legitimate query strings and fragments after structural validation. Default to `/` for invalid targets.

**Accept.** Tests cover normal page/filter return and reject absolute, authority-bearing, malformed, and normalized cross-origin targets. Keep the analysis selection cookie behavior.

## A02 — Security Misconfiguration

### A02-1 · P2 · Code, proxy unknown · Sensitive responses lack a shared browser policy

The only middleware cache header is for static files. CSV and PDF exports specify `private, no-store`, while regular signed-in pages, raw alert JSON, and the EVE download lack the same policy at the app boundary. The checked-in app also provides no shared CSP or frame protection. Interactive templates use inline scripts and handlers. API docs are disabled and static serving points at `web/static`. [App factory and middleware](../netseer/src/api/main.py#L44-L89), [raw alert](../netseer/src/api/routers/alerts.py#L386-L392), [EVE export](../netseer/src/api/routers/network.py#L280-L293), [CSV export](../netseer/src/api/routers/cases.py#L191-L208), [inline handlers](../netseer/web/templates/network.html#L140-L185)

**Fix.** Give dynamic sensitive responses `Cache-Control: private, no-store` and apply `frame-ancestors`, `X-Content-Type-Options: nosniff`, and a referrer policy consistently. Roll out script CSP with nonces or external scripts after moving inline event handlers. Align proxy and app rules with A04-1.

**Accept.** Verify headers for login, protected HTML, API JSON, downloads, redirects and errors. Static files still revalidate. Smoke-test charts, live refresh, and confirmation forms with the enforced policy.

### A02-2 · P2 · Code and host modes · Capability-bearing helpers rely on app-writable inputs

App and capture units use the `netseer` account. The scan unit launches a script from the app checkout with `CAP_NET_RAW` and `CAP_NET_ADMIN`. Both units read environment files the app writes. Exact sudoers rules, `NoNewPrivileges` and a capability bounding set limit exposure, but the scan script path does not isolate the executable from a compromised app account. Host unit files existed and were mode `0644`. Their installed contents and full write paths were not verified. [Scan unit](../netseer/config/systemd/netseer-scan@.service#L8-L17), [capture unit](../netseer/config/systemd/netseer-live@.service#L8-L21), [sudoers](../netseer/config/sudoers.d/netseer#L1-L5), [environment writer](../netseer/src/engine/discovery.py#L30-L37)

**Fix.** Have the owner install the helper and service config under root-owned paths with protected parents. Constrain dynamic inputs to validated NICs and data under the dedicated capture directory. Review unit identities, writable paths, required capabilities and the ownership of every input used by root-run rule updates.

**Accept.** Read-only ownership checks show the web account cannot replace the installed helper or unit. An owner-run smoke test confirms the allowed capture/scan functions still work with the tightened service policy.

## A03 — Software Supply Chain Failures

### A03-1 · P2 · Advisory · Two installed Python versions match published advisories

`pip-audit 2.10.1` queried PyPI for the installed `.venv` and reported two advisories among 71 distributions. `pip show` identifies their direct dependents.

| Installed package | Advisory and fix | NetSeer relevance |
|---|---|---|
| `opentelemetry-api 1.45.1` | CVE-2026-126360. Fixed in `1.45.2`. | FastAPI depends on it. The installed FastAPI telemetry code can extract request context. Whether that path executes in NetSeer is unverified. [Advisory](https://github.com/advisories/GHSA-mf5v-w3w3-f6cg) |
| `Pillow 13.0.0` | CVE-2026-137940. The checked advisory lists no patched version. | `mitreattack-python` depends on it. Repository search found no direct ImageMath use. Transitive reachability is unverified. [Advisory](https://github.com/advisories/GHSA-rr9w-vmjp-9cg9) |

**Fix.** Resolve OpenTelemetry to a compatible patched version, then audit the resulting lock and rebuilt venv. Track Pillow until a fixed version is available or a reviewed dependency change removes it. Review application and transitive reachability before assigning an exception or an exposure claim.

**Accept.** The rebuilt environment passes the test suite and dependency check. The OpenTelemetry advisory clears. The Pillow result has a recorded owner, reachability assessment, and review date if unresolved.

### A03-2 · P2 · Code · Build and dependency provenance are incomplete

`requirements.txt` pins direct packages. It does not pin or hash the full resolved dependency tree. Vendored assets have versions and source URLs. No dependency lock or CI advisory workflow appeared in tracked files. Ubuntu tools, Suricata rules, and Ollama models follow separate update paths. Advisory testing of the exact declared Chart.js and Cytoscape npm versions returned zero known advisories. That check covers registry package versions. Vendored file provenance needs its own check. [Python requirements](../requirements.txt#L1-L10), [vendor inventory](../netseer/web/static/vendor/README.md#L1-L7), [tool setup](../docs/PROTOTYPE-BRIEF.md#L17-L29)

**Fix.** Produce a reviewed, hash-locked Python resolution, inventory deployed native tools and models, and record origins and hashes for vendored assets after verifying against trusted releases. Run dependency audits in CI and record an owner for native package updates. Keep scanner packages outside the runtime venv.

**Accept.** A clean build resolves the recorded versions and checks hashes. A scheduled check reports missing hashes and newly published advisories for covered components. Record the scope of scans and any exceptions.

## A04 — Cryptographic Failures

### A04-1 · P1 · Code, deployment conditional · Launcher permits cleartext credentials and sessions

`netseer.sh` launches Uvicorn on `0.0.0.0:8000` without TLS. Checked-in `secure_cookies` is false, so the launcher alone provides neither browser HTTPS nor Secure cookies. If clients use the direct HTTP endpoint, passwords, session cookies and analysis traffic can traverse that connection in cleartext. At audit time `ss` showed no listeners on 8000 or 443 and Ollama listening on `127.0.0.1:11434`. The observation describes this host at that time. [Launcher](../netseer.sh#L59-L72), [app config](../netseer/config/netseer.toml#L19-L31), [cookie helper](../netseer/src/api/deps.py#L176-L178)

**Fix.** Require HTTPS for browser access outside local development. Bind Uvicorn to loopback or an isolated socket behind a TLS proxy and block direct access. Set Secure cookies and trusted host/forwarded-header policy. Choose one layer to derive the canonical client IP from explicitly trusted peers. Verify streamed uploads through the proxy with the current configured limits.

**Accept.** Authorized staging checks show no direct HTTP backend access from client networks. HTTPS returns Secure, HttpOnly, SameSite cookies. Spoofed forwarding headers do not alter audit attribution. Login, session extension, logout, exports and streamed upload behave correctly.

### A04-2 · P2 · Host and code · Sensitive files rely on parent-directory protection

The default DB was `0644`, its directory, `pcaps/` and `eves/` were `0775`, and the launcher log was `0664`. The home directory was `0750`, which limits traversal. Effective access by other accounts, ACLs, and backups was unverified. API key material was `0600`. API keys use Fernet, passwords use Argon2id, and random session tokens are stored as digests. The key path is global even when the DB and data paths are overridden. [Key handling](../netseer/src/keystore.py#L15-L47), [DB creation](../netseer/src/database/db.py#L17-L34), [password/session code](../netseer/src/api/auth.py#L58-L73), [session digests](../netseer/src/api/auth.py#L148-L167)

**Fix.** Provision a private service-owned data root and restrictive creation modes for DB, WAL/SHM, captures, logs and backups. Document access that the capture group actually needs. Ensure alternate or staging instances use their own key path. Define rotation and protected backup of the key and database.

**Accept.** Fresh and migrated temporary installations pass a file-mode and access check, including sidecars and a sample backup. Capture and restore still work. Temporary instances cannot read the default instance key by accident.

## A05 — Injection

### A05-1 · P3 · Control review · Preserve context-specific escaping

Sampled SQL uses bound values and allowlisted structural fragments. Tool launchers pass argv lists. Jinja data uses `tojson` in sampled scripts, the AI renderer escapes model text, and CSV exports run data cells through an existing formula guard. Some views still build HTML in JavaScript or use inline event handlers. The file-delete handler interpolates a sanitized upload filename into a JavaScript string. This source review established these controls and residual review areas. It did not establish a reachable SQL, shell, template or browser injection flaw. [SQL ordering](../netseer/src/api/deps.py#L222-L227), [process invocation](../netseer/src/engine/ingest.py#L306-L348), [filename normalization](../netseer/src/engine/ingest.py#L94-L105), [AI rendering](../netseer/src/api/routers/ai.py#L32-L40), [map rendering](../netseer/web/templates/devices.html#L453-L483), [CSV guard](../netseer/src/api/routers/cases.py#L186-L207)

**Fix.** When doing A02-1, replace dynamic inline handlers with listeners and text-only DOM operations. Review each export for its output format. Preserve SQL parameter binding and argument-list subprocess calls. Track model input integrity under A08-2.

**Accept.** Use inert marker text with quotes, line breaks, markup-like characters and spreadsheet-significant prefixes in fixture fields. Verify literal rendering and unchanged filters, links and downloads.

## A06 — Insecure Design

### A06-1 · P2 · Code · Signed-in work can accumulate and consume quota

Explanation jobs deduplicate per case and intent. A new pair starts a daemon thread, then the global LLM lock serializes inference. There is no overall admission limit. The on-demand TI route checks IP syntax and global scope, but does not require the IP to exist among observed external hosts. It lacks shared admission limits for distinct lookups. VT waits under a lock, and the batch limit applies only to batch jobs. Cloud impact requires configured keys. [AI admission](../netseer/src/api/routers/ai.py#L163-L178), [LLM lock](../netseer/ai/explain.py#L94-L115), [job creation](../netseer/ai/explain.py#L150-L177), [TI route](../netseer/src/api/routers/devices.py#L280-L287), [TI limits](../netseer/src/engine/ti.py#L76-L154)

**Fix.** Bound queue size and per-account pending work before spawning or reading evidence. Restrict paid TI lookup to observed, authorized analysis data if the owner confirms that scope. Coalesce same-IP work and share per-provider budgets across batch and interactive paths.

**Accept.** Mocked backends show bounded workers and a predictable busy response. Duplicate jobs share work. Cached hits still return. Out-of-scope lookups cause zero outbound calls. Queued cancellation and provider outage release capacity.

### A06-2 · P2 · Code · Size checks do not reserve capacity or bound EVE record memory

Upload admission uses client-announced size for session and free-disk checks. The stream checks the full configured per-file maximum before requiring the announced size at EOF. Concurrent jobs can consume the same apparent free space. The EVE parser reads a complete line into memory. The upload sniff limit controls the first-line validation buffer only. [Reservation and stream](../netseer/src/engine/ingest.py#L131-L239), [analysis disk estimate](../netseer/src/engine/ingest.py#L592-L608), [EVE reader](../netseer/src/engine/logger.py#L739-L757)

**Fix.** Enforce the reserved byte count before writing each chunk, reserve shared capacity across accepted work, and release reservations on every exit. Bound record length and document how oversized or incomplete records affect analysis completeness. Keep the configured per-file and per-session limits.

**Accept.** Small temporary fixtures model competing reservations, early EOF and a record above the chosen test limit. Assert bounded disk/memory reads, clear status, and preservation of earlier files.

## A07 — Authentication Failures

### A07-1 · P1 · Code, exposure conditional · First reachable visitor can claim admin

When no admin exists, middleware routes visitors to setup. `POST /setup` accepts a CSRF token from its public form and creates the first administrator without a local provisioning check. Detonate returns the service to this state. The unique role index limits account count. It does not prove that the first administrator is the owner. [First-launch middleware](../netseer/src/api/main.py#L62-L76), [setup route](../netseer/src/api/routers/setup.py#L17-L47), [reset response](../netseer/src/api/routers/settings.py#L308-L328), [role constraint](../netseer/src/database/schema.sql#L3-L13)

**Fix.** Owner selects loopback-only provisioning or a short-lived, one-use bootstrap proof delivered out of band. Allow localhost access only through an explicitly trusted transport. Atomically close setup after success. Apply the same gate after reset.

**Accept.** A remote unprovisioned fixture client cannot create admin. The authorized owner can provision once. Concurrent attempts and stale proof cannot create or replace admin. Setup returns 404 after completion.

### A07-2 · P2 · Code, proxy unknown · Login work is bounded by username only

Account lockout applies after five consecutive failures in 15 minutes for five minutes. Unknown names get dummy Argon2 verification and login-attempt rows. There is no app-side source/global admission limit before that expensive work. The first lock check and failed-attempt insertion are separate, so concurrent requests can pass the same admission check. Successful sessions have server-side expiry and deletion on logout and password reset. [Authentication flow](../netseer/src/api/auth.py#L96-L145), [login route](../netseer/src/api/routers/auth.py#L27-L46)

**Fix.** Apply source and global budgets before password verification, cap concurrent verification, and age out attempts beyond the operational window while retaining audit evidence by policy. Keep account lockout and generic failure behavior. Add proxy-compatible attribution first under A04-1.

**Accept.** With a stub verifier and test clock, track per-source and total verification counts. Concurrent and rotating-username attempts stay within configured budgets. Valid login, expiry and revocation tests still pass.

## A08 — Software or Data Integrity Failures

### A08-1 · P2 · Code · Mutable rule and vendor updates lack a recorded integrity gate

The web maintenance route invokes the system rule updater, then rebuilds the KB. The app does not record the exact accepted rule sources, versions or hashes in that sequence. Wireshark vendor data follows HTTPS redirects and is accepted based on parsed row count before atomic replacement. HTTPS authenticates transport to the selected endpoint. The application layer does not pin the artifact or record a reviewed checksum. Security or content validation performed by the system rule updater is deployment-specific. [Rules update](../netseer/src/api/routers/settings.py#L190-L215), [vendor update](../netseer/src/engine/oui.py#L153-L169), [KB publication](../netseer/ai/kb/build_kb.py#L127-L159)

**Fix.** Inventory trusted upstream sources. Verify upstream signatures or published checksums where available. Otherwise stage and explicitly approve a recorded hash from the trusted source before promotion. Validate rule/config compatibility and vendor size/format, bind artifacts and KB versions, and keep the last known-good set.

**Accept.** Mocked mismatches and invalid artifacts leave active inputs intact. A successful promotion records source, version or hash, actor and outcome. A failed KB rebuild cannot silently present new rules and old knowledge as one version.

### A08-2 · P2 · Code and integrity limits · Evidence provenance and model trust boundary

Admin EVE imports get first-record shape and checksum checks. Those establish format and duplicate identity. Imported records remain claims from another sensor, with its own rules and clock. Evidence text can flow into the model prompt. The application flattens lines, parses model JSON and checks evidence references and other claims. Verifier scope excludes semantic faithfulness. [EVE checks](../netseer/src/engine/ingest.py#L216-L239), [import contract](../docs/CONCEPTS.md#A13-analyses--network-selection), [prompt](../netseer/ai/prompt_maker.py#L287-L302), [generation and verification](../netseer/ai/explain.py#L101-L127), [verifier scope](../netseer/ai/verifier.py#L1-L5)

**Fix.** Preserve origin, sensor and rule version when known. Mark unverified origin explicitly through exports and explanations. Treat imported and observed strings as data in model messages. Require operator review of recommendations and confirm which evidence fields may leave the host in cloud mode.

**Accept.** Synthetic imported data keeps its source label through analysis, exports and explanation. A stub model response that lacks supporting evidence stays visibly flagged. Default local mode never submits the evidence to a cloud provider.

## A09 — Security Logging and Alerting Failures

### A09-1 · P2 · Code · Denials and sensitive actions lack consistent audit coverage

Login, lockout, logout and session expiry generate events. Shared role and CSRF denials raise an error without a security event. Some upload, EVE export and case review rows omit IP/MAC despite receiving or being able to receive the request. Review of the app and launcher found local logs and an admin UI. An operator alert destination was unverified. [Auth audit](../netseer/src/api/routers/auth.py#L35-L44), [role guard](../netseer/src/api/deps.py#L155-L173), [CSRF guard](../netseer/src/api/deps.py#L269-L284), [upload audit](../netseer/src/api/routers/network.py#L111-L124), [EVE export audit](../netseer/src/api/routers/network.py#L280-L293), [case review](../netseer/src/api/routers/cases.py#L372-L383), [audit sink](../netseer/src/database/db.py#L113-L119)

**Fix.** Add bounded, structured denial events and audit sensitive actions consistently. Include trusted actor/source, action and outcome. Use MAC as optional context. Exclude credentials, keys, cookies and capture content. Feed explicit alert rules for repeated failures and critical maintenance actions into an owner-monitored destination.

**Accept.** In fixtures, representative denial and success paths emit the expected fields, and a stub notification sink receives a deduplicated alert. Verify behavior when the audit sink fails and that exception data contains no secrets.

### A09-2 · P2 · Code · Audit history shares the application's deletion boundary

Admins can clear audit tabs. Factory reset deletes audit rows before writing a new reset event. An incident review after the clear or reset depends on an independent copy which this audit did not verify. The 90-day default retention setting applies to analysis data. [Clear route](../netseer/src/api/routers/information.py#L66-L75), [factory wipe](../netseer/src/engine/ingest.py#L619-L630), [reset audit](../netseer/src/api/routers/settings.py#L322-L328), [retention sweep](../netseer/src/engine/retention.py#L33-L49)

**Fix.** Send security events to a protected sink outside the app account's deletion boundary. Decide with the owner which metadata and retention period are appropriate. Record reset intent and outcome durably while preserving the local clear/reset workflow.

**Accept.** Exercise clear and reset on disposable data. The independent sink retains the preceding events and identifies the actor, action and result. No secret or raw network evidence leaves the approved boundary.

## A10 — Mishandling of Exceptional Conditions

### A10-1 · P1 · Code · Upload failure cleanup can delete existing captures

**Status 2027-01-02: main defect fixed.** Cleanup does nothing when no upload is open, and storage errors undo the upload. Still open: staged files with publish after validation, one writer per upload, and partial files left by a crash.

The upload handler calls `abort_upload` for any `IngestError` during sink construction or streaming. If no reservation exists, the sink rejects the request. Cleanup treats the absent reservation like a new session and unconditionally removes the capture directory. The DB delete in that branch checks `status = 'uploading'`. The filesystem removal has no equivalent guard. With admin access and valid CSRF, a stale or invalid upload can therefore leave a valid analysis row pointing to missing captures. The handler also leaves generic I/O errors outside its cleanup branches. [Request handling](../netseer/src/api/routers/network.py#L128-L150), [sink creation](../netseer/src/engine/ingest.py#L183-L195), [cleanup](../netseer/src/engine/ingest.py#L242-L251)

**Fix.** Make cleanup a no-op for absent or stale reservations. Tie abort to the acquired upload attempt and remove only its temporary file. Publish only a fully validated file. Let one writer acquire a reservation. Handle I/O failure and cancellation through the same attempt-scoped cleanup. Review startup recovery for abandoned staged files.

**Accept.** Fixture checks preserve all prior files and rows on missing or stale reservations, competing writers, duplicate or short streams, cancelled requests and injected I/O failures. A successful upload still stores one file and one digest.

### A10-2 · P1 · Code · Destructive operations can report success with surviving data or active capture state

**Status 2027-01-02: fixed.** Delete and Detonate refuse while a job runs or a live session is open, under one lock shared with starts. Files are removed before rows, so a failed removal is shown, audited and retryable. Not covered: a vendor or threat-intelligence lookup still running after its job ended.

`delete_analysis` removes DB records before deleting directories and ignores filesystem errors. Retention calls that helper and records expiry on return. Detonate commits table deletion before file cleanup and checks offline work states only. A running live session uses separate states. Reset may remove the session state the stop path needs. These paths can leave private files behind or fail after irreversible DB work. [Delete sequence](../netseer/src/engine/ingest.py#L530-L554), [retention caller](../netseer/src/engine/retention.py#L33-L49), [reset guard](../netseer/src/api/routers/settings.py#L308-L328), [wipe sequence](../netseer/src/engine/ingest.py#L619-L633), [live stop dependency](../netseer/src/engine/live.py#L218-L238)

**Fix.** Guard deletion and reset against active capture and jobs under the same coordination boundary used for starts. Require a confirmed stop before erasing stop state. Make filesystem failure visible and recoverable, for example by retaining enough deletion state to retry. Report success only after the intended data and processes are gone.

**Accept.** Stub live and offline jobs and inject cleanup errors on temporary paths. Busy reset refuses before partial changes. Retry removes remaining files. A failed cleanup cannot generate a successful expiry audit event.

### A10-3 · P2 · Code · Input and tool failure paths can escape controlled outcomes

The shared CSRF comparison uses Python's string `compare_digest`, which expects ASCII. Submitted form tokens can contain other characters. Pagination also performs raw integer conversion after `isdigit()`, which accepts some Unicode characters that `int()` rejects. Offline tool polling waits for exit before draining stderr, with no overall deadline and an unbounded wait after termination. A blocked tool can hold the offline run lock. [CSRF comparison](../netseer/src/api/deps.py#L269-L284), [paging](../netseer/src/api/deps.py#L230-L240), [tool runner](../netseer/src/engine/ingest.py#L314-L332), [run lock](../netseer/src/engine/ingest.py#L32-L41)

**Fix.** Validate token and page inputs before conversion, preserving fail-closed CSRF. Drain child stderr while running, bound diagnostics, and add deadlines plus terminate/kill escalation. Release the run lock and persist a useful failure state after cleanup.

**Accept.** Malformed inputs return the documented rejection or page fallback. Stubbed child processes cover progress, stderr, timeout, and cancellation. The job clears its resources and the next legitimate job can start.

## Verification and implementation handoff

- `.venv/bin/python -m pip check` returned “No broken requirements found.” This checks dependency consistency.
- `pip-audit --path .venv/lib/python3.12/site-packages --vulnerability-service pypi` assessed the installed venv. A03-1 records the two results. A scratch npm audit used the versions in the vendor inventory.
- `.venv/bin/python -m pytest netseer/tests -q` had **702 passed, 1 failed, 2 warnings**. The failure was `test_completeness_is_admin_only_and_never_breaks_the_page`, which expects the previous label in the edited AI template. The failed test passed in a clean source export of the recorded commit. [Assertion](../netseer/tests/test_ai.py#L719-L725), [template](../netseer/web/templates/ai.html#L31-L35)
- Owner decisions before implementation involve the User role matrix, bootstrap flow, TLS/proxy rollout, audit destination, and update approval. Keep fixes scoped to one finding or tightly coupled pair per change. Update the audit row with the implementing commit and a passing acceptance check.
- Native tools, deployed Suricata rules, model artifacts, end-to-end TLS/proxy behavior and real capture stop/reset behavior still need dedicated verification. Priority ratings reflect the checked-in application and the stated small-network deployment.
