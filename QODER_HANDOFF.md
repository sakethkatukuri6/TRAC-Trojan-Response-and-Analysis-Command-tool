# TRAC continuation handoff (2026-12-06)

## Current state

- Working branch: `m6-m7-contract-integration`
- Canonical remote: `origin` -> `https://github.com/sakethkatukuri6/TRAC-Trojan-Response-and-Analysis-Command-tool.git`
- Baseline for this continuation: `74e9d64`, containing the three November 19
  upgrades above `main` (`f7e126f`). Use `git log -5 --oneline` for the current tip.
- Push only `m6-m7-contract-integration`. A later reviewed PR will merge it into
  `main`; do not push or merge `main` as part of routine development.
- The old ACE fork and early-MVP state in previous handoffs are superseded.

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

Verification for this slice: full `pytest -q` reports **486 passed, 52 subtests
passed** (including contract tests); the standalone contract runner reports
**21 passed**; gates report **ok M1-M8**; the browser runner reports **5 passed**.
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
- `m1_ingestion/scanner.py` now streams bytes to ClamAV stdin, rather than
  writing a raw sample to disk.

## Next one priority

**Harden the M8 upload stream and sample custody.** The route still calls
`await file.read()` before checking the cap. Investigate multipart spooling as
well as application buffering: `UploadFile` can put a large plaintext upload in
a temporary file before the handler starts. Enforce limits while receiving
bytes, preserve M1 encrypted storage, and test rejection/cleanup without live
malware. Do not claim a bounded `file.read()` alone prevents framework spooling.

Keep this Dev3 work within M1/M7/M8 and related tests/docs. Detection quality
(M2/M4/M5) and sandbox infrastructure (M3/CAPE) remain the other developers'
tracks. The upload/result/report wiring is already implemented; do not rebuild
it from the old handoff.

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
