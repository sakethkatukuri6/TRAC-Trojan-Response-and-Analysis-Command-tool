# TRAC continuation handoff

## Current state

- Working branch: `m6-m7-contract-integration`
- Canonical remote: `origin` -> `https://github.com/sakethkatukuri6/TRAC-Trojan-Response-and-Analysis-Command-tool.git`
- Baseline for this continuation: `74e9d64`, containing the three November 19
  upgrades above `main` (`f7e126f`). Use `git log -5 --oneline` for the current tip.
- Push only `m6-m7-contract-integration`. A later reviewed PR will merge it into
  `main`; do not push or merge `main` as part of routine development.
- The old ACE fork and early-MVP state in previous handoffs are superseded.
- This upload-deadline slice starts at `31d4392`; use `git log -5 --oneline`
  for its final commit after push. The target branch and canonical remote are unchanged.
- This M8 responsiveness slice starts at `bbb6960`; its worker, cancellation,
  and verification details are in the continuation section below.

## Qoder's last completed work

- `387599d`: declared the real YARA dependency.
- `2fb8a8e`: added real Prometheus metrics and monitoring configuration,
  persistent volumes, required compose secrets, and a non-root image.
- `74e9d64`: added M8 login/logout, an HttpOnly session cookie verified with
  M7's signing configuration, and server-side analyst/admin upload permissions.

Qoder explicitly left console read/report authentication unfinished. This
continuation closes it: analysis listing, detail views, PDF/HTML reports, and
sandbox health require an analyst/admin session. Missing, invalid, or expired
sessions return 401; other roles return 403. Private and session responses use
`Cache-Control: no-store`. The login shell, `/api/health`, and `/metrics` remain
public. Dashboard login loads existing results; logout/expiry clears sensitive
state and pending uploads, and late responses cannot restore the old results.

## Upload streaming and sample custody

M1, M7, and M8 now use `m1_ingestion/uploads.py`, a shared streaming multipart
reader with no File/Form body parameters that could trigger framework spooling.
The public multipart fields remain documented from the committed contract.
The reader caps file bytes at the contract limit, rejects excessive metadata,
duplicates, malformed/truncated bodies and disconnects, and closes its RAM
buffer on every completion/failure/cancellation path. M1/M7/M8 authenticate before
reading any sample bytes. M7 still proxies to M1; M8 still uses the real pipeline
and M7 persistence. The static engine still needs the complete bounded sample
in RAM; this change does not make analysis constant-memory.

The Nginx template now disables request buffering with upstream HTTP/1.1.
Deployments must actually reload that template or configure equivalent streaming
on their own proxy. `check_proxy_upload.py` exercises it against live Nginx/TLS:
the old setting reproduces plaintext body spooling, the fixed setting does not
spool sized or chunked uploads. Inputs are generated harmless bytes only.

Host clamscan auto-execution is removed: `clamscan -` itself writes stdin to a
plaintext temporary file. M1 keeps the in-memory EICAR test-signature check and
reports `clamav_result=not_run` otherwise. Real M2 PE/YARA analysis is unchanged.

## M1 sample endpoint authentication

M1 now verifies M7's existing signed user/module JWTs. Tokens need a valid
signature, expiry, subject, token type and role. `analyst`/`admin` users may
upload, download, and read metadata. Module service tokens are restricted:

- Upload: M1 and M7 only, including M7's proxy upload route.
- Raw download: M1, M2, M3, M4, M5, M7.
- Metadata: M1-M8.

Missing/invalid/expired credentials return 401 with a Bearer challenge;
authenticated identities outside the operation's permission set return 403.
Rejection happens before receiving a sample or accessing the vault. Sample IDs
are UUID-validated, downloads are attachments, and M1 sample responses disable
caching and MIME sniffing. `/health` remains public. No host sample execution
or plaintext upload spooling was added.

M1 and M7 must share `MODULE_SECRET` and `USER_SECRET`. A shared development
checkout uses the existing ignored `.secrets` fallback; separate service
deployments need matching provisioned keys. M7 still sends its own signed M7
service token to M1. Upstream 401/403 becomes a sanitized
`502 M1_INTAKE_AUTH_FAILED`, with a signing-configuration hint and no echoed
upstream response body. M8's cookie-authenticated in-process analysis path is
unchanged. See README for the endpoint permission matrix and startup commands.

## Concurrent upload admission

Each M1/M7/M8 application has a thread-safe, nonblocking admission gate set at
construction by `TRAC_MAX_CONCURRENT_UPLOADS` (positive integer; default 2).
Invalid configuration prevents startup. The shared upload reader reserves a
slot after authentication and before buffer allocation or request-body reads.
A full service immediately returns `503 UPLOAD_CAPACITY_EXCEEDED` with
`Retry-After: 1` and `Cache-Control: no-store`; it does not queue the request.
The reservation lasts through the handler and buffer cleanup, including M7's
forwarding and M8's pipeline. Every failure/cancellation/disconnect path
releases capacity. Health probes and other endpoints remain available.

Gates are independent per application and worker, not a deployment-wide memory
budget. Worker/replica counts multiply available slots; analyzers may make
additional copies of a sample. M7 may already have buffered an admitted upload
when downstream M1 rejects for its own capacity. M7 preserves that rejection as
503 with retry guidance, and sanitizes other M1 503 responses. No automatic
upload retries or plaintext spooling were added. The setting is documented in
README, `.env.example`, the Compose service environments, and OpenAPI.

## Upload receipt deadline

`TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS` configures a positive finite total receipt
deadline per admitted upload (default 120 seconds, read at service construction).
Zero, negative, nonnumeric, NaN and infinite values prevent startup. The shared
reader uses an absolute monotonic deadline and cancellable receipt task; a
trickling client cannot extend its allowance by sending another chunk.

Expiry returns `408 UPLOAD_RECEIVE_TIMEOUT` with no-store caching, cancels the
reader, closes its RAM buffer and releases its slot before anything reaches
the vault. Incomplete HTTP/1.x requests close their connection. The complete
multipart body must finish before expiry, including the end of the stream.
M7 preserves a downstream M1 408 without echoing the upstream body.

The receipt timer ends before yielding to the handler, so analysis and M7
forwarding are excluded. The slot and buffer still live through handler
cleanup. Each service times its own receipt separately; proxy, HTTP-client and
sandbox timeouts are independent. No retries or plaintext spooling were added.

## Analysis path

The safe, evidence-backed path is implemented in `m7_core/services/pipeline_runner.py`:

1. M1 accepts a PE or MalwareBazaar ZIP and stores it encrypted and defanged.
2. M2 (`m2_static/analyzer.py`) parses real PE headers, imports, sections,
   entropy, strings, and embedded URLs without executing the submitted file.
3. M3 (`m3_dynamic/inference_engine.py`) skips execution without a configured
   isolated CAPE lab. Static capability markers remain labelled as static.
4. M4 extracts defanged, evidence-backed IOCs.
5. M5 produces weighted scores whose listed component contributions equal the
   score, and does not fabricate an intelligence-provider hit.
6. M6 creates only dry-run response actions.

For actual dynamic execution, M3 contains a CAPEv2 HTTP API adapter. It is
enabled only when `TRAC_CAPE_URL` is set, and authenticates with CAPE's
documented `Authorization: Token <TRAC_CAPE_TOKEN>` header. The configured CAPE
instance must be an isolated lab whose guest reverts to a clean snapshot: TRAC
publishes `sandbox.reverted = true` only when the operator attests it with
`TRAC_CAPE_SNAPSHOT_REVERTED=true`, and every other path (unreachable host,
rejected token, timeout, failed or malformed report, non-isolated route) fails
closed with a sanitised error. See `CAPE_LOCAL_LAB.md`. Never execute malware on
the developer workstation.

## Verification

Run from the repository root:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m unittest discover -s contract\tests -v
.\.venv\Scripts\python.exe contract\tools\check_all.py --repo-root .
```

Optional browser regressions (Node.js 20+ and installed Edge/Chrome):

```powershell
npm ci --prefix m8_ui_devops/tests/browser
npm test --prefix m8_ui_devops/tests/browser
```

The browser helper starts a disposable loopback console, SQLite database,
encrypted vault, and reports directory, using a generated benign PE that is
never executed. It does not use the operator's data or credentials. See README
for Python/browser executable overrides.

Verification for the upload-deadline slice: full `pytest -q` reports **744 passed,
52 subtests passed** (including contract tests); the standalone contract runner
reports **21 passed**; gates report **ok M1-M8**; the browser runner reports
**6 passed**. The focused deadline/admission/streaming/proxy suite reports
**149 passed**. New cases cover invalid finite deadlines, stalls before bytes,
after a sample prefix and after the final multipart boundary, continuous
trickling, parser work that does not yield to the event loop, buffer closure,
capacity reuse and a real M1 timeout through M7. A controlled handler runs past
the receipt deadline while retaining its slot, proving analysis is excluded.
Prior authentication, admission and plaintext-spooling regressions remain in
the full suite. Test helpers restore temporary Starlette State settings
explicitly: the installed pytest's dynamic-attribute undo can delete them.

A three-process Uvicorn smoke check also passes over real loopback HTTP with
capacity set to 1 and a 0.3-second receipt deadline. For each of M1, M7 and M8,
both a header-only stalled client and a client trickling multipart bytes every
25 ms get `408 UPLOAD_RECEIVE_TIMEOUT`, no-store headers and a closed
connection. No partial sample reaches the vault; health remains available and
a subsequent benign upload succeeds (M1/M7 202; M8 200). All six live timeout
checks pass. No malware was executed.

## M8 responsiveness continuation

Starting from `bbb6960`, M8 now runs `run_full_pipeline` through
`asyncio.to_thread` behind a cancellation shield. Health and session requests
can run while analysis is active. The upload admission slot and RAM buffer stay
owned until the worker ends. If the client disconnects during analysis, M8
waits for the result, persists it through M7, then propagates cancellation; if
analysis or persistence fails, the dependency closes the buffer and releases
capacity.

The regression tests hold analysis at a controlled wait and verify health and
session access, immediate overload rejection, cancellation with persistence,
buffer closure and capacity reuse, plus pipeline-failure cleanup. Latest
verification: root `pytest -q` **747 passed, 52 subtests passed**; M8 suite
**93 passed**; standalone contract tests **21 passed**; `check_all.py` reports
**ok M1-M8**; browser tests **6 passed**; `git diff --check` clean. A
pytest-asyncio fixture-loop-scope deprecation warning remains. No malware was
executed.

## CAPE deployment continuation

M3 already has the CAPEv2 HTTP adapter (health preflight, file submission, task
polling, report parsing and fail-closed isolation/snapshot checks). A blank
`TRAC_CAPE_URL` correctly skips dynamic analysis. The root and M8 DevOps Compose
files now pass `TRAC_CAPE_URL`, `TRAC_CAPE_TOKEN`, and
`TRAC_CAPE_SNAPSHOT_REVERTED` to their API/console pipeline services; the
snapshot flag defaults to false. The sandbox health response now reports
`safety_unverified` while CAPE is reachable but reversion is unattested. Tests
cover both compose wiring and this health state.

CAPE remains the selected backend because it fits the existing adapter and
Windows guest workflow. DRAKVUF's upstream requirements list Hyper-V as
unsupported, while YEMU describes its automated behavior pipeline as Linux-guest
only and says it is not yet production-hardened. See [CAPE installation](https://github.com/kevoreilly/CAPEv2/blob/master/docs/book/src/installation/host/installation.rst),
[DRAKVUF Sandbox requirements](https://github.com/CERT-Polska/drakvuf-sandbox),
and [YEMU](https://github.com/ogshrug/YEMU). No alternate backend was added
without a live Windows-analysis validation target.

This developer machine has Kali under WSL2, but the current WSL user cannot open
`/dev/kvm`; Docker is absent. No `.env`, CAPE URL, or token is configured. Do
not try to install CAPE into this WSL developer environment or execute samples
on the workstation. The Compose change is config wiring only; no live CAPE
submission or sandbox run has been verified.

The preceding upload-streaming slice verified live Nginx 1.30.8/TLS: the old
buffering setting creates a body tempfile, while the updated template streams
sized and chunked uploads without spooling. That configuration is unchanged in
the authentication slice. The CLI tests isolate their vault/key configuration so an
operator vault or a prior run's duplicate sample cannot affect their expected IDs.
`git diff --check` is clean. The pre-existing pytest-asyncio fixture-loop-scope
deprecation remains. Local Python is 3.10; CI uses 3.11. If this machine's
`NO_PROXY` includes `[::1]`, use `$env:NO_PROXY='localhost,127.0.0.1'` for local
checks; that malformed proxy entry breaks the installed httpx version.

## Important truthfulness rules

- Do not label static imports, strings, or filenames as observed runtime
  behavior.
- Do not generate dummy PIDs, dropped-file hashes, registry targets, C2 hosts,
  beacon frequency/jitter, or threat-intel hits.
- A ZIP password such as `infected` is input to archive extraction only; do not
  write its payload to an unprotected temporary file.
- `m1_ingestion/scanner.py` must not invoke host clamscan. Its stdin implementation
  writes plaintext temp files too; piping bytes to it is not a custody fix.

## Next one priority

**Provision and verify the isolated CAPE host.** The adapter and Compose
settings are ready, but there is no CAPE instance configured on this machine.
Use a dedicated Ubuntu/KVM analysis host with a no-egress guest network, clean
snapshot rollback and management-only API access; follow `CAPE_LOCAL_LAB.md`.
Set the endpoint and token in an untracked local `.env`, verify CAPE health,
queue, machine availability, route isolation and real snapshot reversion, then
attest `TRAC_CAPE_SNAPSHOT_REVERTED=true`. First submit only a benign lab-check
file. Keep VirusTotal-inspired persisted M7 job status as a later M8/M7
coordination item, and keep detection work with its owner.

This continuation owns the M3/CAPE bring-up plus its deployment config and
verification. Detection quality (M2/M4/M5) remains on its developer's track.
The upload/result/report wiring is already implemented; do not rebuild it from
the old handoff.

Keep API/contract ownership intact: M7 writes pipeline/database state; M6 owns
only `response_actions`; destructive response actions remain dry-run unless
explicitly approved.

Before each meaningful slice:

```powershell
git status --short --branch
git fetch origin
```

After focused tests and `git diff --check`, commit and push only the feature
branch:

```powershell
git add <only-intended-files>
git commit -m "feat: <short description>"
git push origin m6-m7-contract-integration
```
