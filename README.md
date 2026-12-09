# Analysis Platform Contract v1.0.0

> **Comprehensive Technical Reference:** See [**DOCUMENTATION.md**](DOCUMENTATION.md) for full architectural diagrams, module specifications (M1–M8), CLI usage, and operations guide.

The single source of truth that lets four people build eight modules in parallel.

```
contract/
  schemas/analysis_result.schema.json   shared result document (JSON Schema 2020-12)
  schemas/events.schema.json            queue message envelope + per-event payloads
  pipeline/state_machine.yaml           states, transitions, retries, section ownership
  api/openapi.yaml                      M7 REST API (mock against this first)
  examples/valid_*.json                 fixtures that must pass
  examples/invalid_*.json               fixtures that must fail (schema or semantic)
  tools/validate.py                     schema + semantic + ownership + event-flow checks
  tests/test_contract.py                unittest suite
```

## Section ownership

| Section | Writer | Event emitted |
|---|---|---|
| sample | M1 | sample.received |
| static | M2 | static.done |
| dynamic | M3 | dynamic.done |
| iocs | M4 | iocs.done |
| detections, score, verdict | M5 | scoring.done |
| response_actions | M6 | response.done |
| pipeline | M7 only | done |

Report generation (M8) emits `report.done`. M7 is the only module that writes to the database.

## Rules enforced

Schema level:
- No file paths anywhere; samples are addressed by `vault_id`. Unknown fields are rejected.
- Sanitized filenames, 100 MiB size cap, SHA-256/MD5 format, ATT&CK ID format.
- Sandbox network mode is `isolated` or `simulated_internet` only.
- `pipeline.status = complete` requires every section; `suspicious/malicious` requires a score.
- Real-mode `quarantine`, `isolate_host`, `block_ip`, `block_domain` require approval; `executed` actions require `executed_at` and `audit_ref`.

Semantic level (`validate.py`):
- IOC domains, IPs, URLs and embedded URLs must be defanged.
- Score components must sum to the score (±1); `malicious` needs score >= 60, `benign` <= 30.
- A finished sandbox run must have reverted its snapshot.
- Modules may only write sections they own; events must follow the state machine.

## Quick start (Windows PowerShell)

Run every command from the repository root in Windows PowerShell.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

If PowerShell blocks the activated scripts, run
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first, or call
`.\.venv\Scripts\python.exe` directly as shown above.

`requirements.txt` is the single tracked dependency file for the MVP. It installs
everything M1-M8 import (pefile, pyzipper, cryptography, SQLAlchemy, alembic,
FastAPI, Uvicorn, python-multipart, pydantic, python-jose, passlib, httpx, stix2,
reportlab, pypdf, jsonschema, PyYAML) plus `pytest` and `pytest-asyncio`. The
per-module `requirements.txt` files remain as module-local records; you do not
need them to run the platform.

## Run the analyst console (M8 over M7)

```powershell
$bootstrapPassword = Read-Host "Initial console admin password" -AsSecureString
$env:TRAC_BOOTSTRAP_ADMIN_PASSWORD = [System.Net.NetworkCredential]::new("", $bootstrapPassword).Password
Remove-Variable bootstrapPassword
.\.venv\Scripts\python.exe -m m8_ui_devops.cli --serve-ui --port 8088 --open-browser
```

The console is served at `http://127.0.0.1:8088`. On an empty database it creates
the `admin` user using `TRAC_BOOTSTRAP_ADMIN_PASSWORD`; without that setting it
prints a one-time random password to the server terminal. The setting does not
reset an existing account. Sign in through **LOGIN** before viewing analyses,
downloading reports, checking sandbox details, or uploading samples. Both
`analyst` and `admin` accounts can use those routes.

For scripted requests, log in and retain the returned cookie. This PowerShell
example prompts for the account password without putting it in command history:

```powershell
$credential = Get-Credential -UserName admin -Message "TRAC console login"
$loginBody = @{
    username = $credential.UserName
    password = $credential.GetNetworkCredential().Password
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8088/api/auth/login `
    -ContentType application/json -Body $loginBody -SessionVariable tracSession
Remove-Variable loginBody, credential
Invoke-RestMethod -Uri http://127.0.0.1:8088/api/analyses -WebSession $tracSession
# Use the browser's Upload Sample control to submit a benign test file.
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8088/api/auth/logout -WebSession $tracSession
```

Private routes return `401` when the session is missing/expired and `403` for
other roles. Their responses disable browser caching. Logout clears the loaded
results and pending uploads from the console, and a session expiry prompts for
sign-in. The login page, basic `/api/health` probe, and `/metrics` remain available
without a session for startup and monitoring.

### Upload storage and limits

M1 `/samples`, M7 `/api/v1/samples`, and M8 `/api/samples/upload` share the
streaming multipart reader in `m1_ingestion/uploads.py`. It reads incoming ASGI
chunks into a capped memory buffer, without FastAPI/Starlette's temporary-file
spooling. M1/M7/M8 routes authenticate before consuming sample bytes.
The existing analyzers require a full sample in RAM: this is a per-request
memory bound, not a constant-memory analysis engine.

- File bytes are capped at the contract's 100 MiB, including chunked requests
  without `Content-Length`. Over-limit files return `413` during receipt.
- Multipart framing/metadata has a separate 64 KiB request allowance; headers
  and each text field are limited to 8 KiB. Duplicate files/fields, unsupported
  parts, truncated forms, and disconnects are rejected before vault ingestion.
- Buffers close on success, rejection, cancellation, and handler failure. Only
  encrypted, defanged sample bytes are persisted by M1; parsed hashes and other
  analysis evidence are stored by M7.
- Each M1, M7, and M8 service worker admits at most two uploads by default.
  Set `TRAC_MAX_CONCURRENT_UPLOADS` to a positive integer before starting the
  service to change this; invalid values prevent startup. Authentication runs
  first. A full worker returns `503`, code `UPLOAD_CAPACITY_EXCEEDED`,
  `Retry-After: 1`, and `Cache-Control: no-store` without allocating a sample
  buffer or reading the request body. It does not queue the request.
- A slot stays reserved through multipart receipt, M7 forwarding or M8 analysis,
  and request cleanup. Completion, validation failure, disconnect, cancellation,
  and handler errors release it. Health checks and other routes do not use
  upload slots. M7 preserves M1's capacity rejection as a retryable `503`.
- Limits are per application/worker, so additional workers and replicas multiply
  capacity. They bound concurrent upload buffers, not total analyzer memory.
  M7 and M1 have independent limits: M7 may already have buffered its bounded
  upload when downstream M1 reports that its own capacity is full.
- Admitted uploads have a total receipt deadline of 120 seconds, configurable
  with `TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS` before startup (positive finite
  seconds; fractional values are allowed). Receiving more chunks does not reset
  it. The complete multipart body, including its ending, must arrive in time.
  Expiry returns `408 UPLOAD_RECEIVE_TIMEOUT` with `Cache-Control: no-store`,
  stops the reader, closes the buffer and releases the slot before vault intake.
  An incomplete HTTP/1.x request also closes its connection.
- The receipt timer ends before analysis or M7 forwarding begins; each
  downstream M1 request has its own receipt deadline. M7 preserves M1's 408
  response without echoing upstream details. Analysis, sandbox, proxy and HTTP
  client timeouts remain separate settings.
- M8 runs its blocking analysis pipeline in a worker thread so health and
  session requests remain serviceable during long analyses. If the client
  disconnects after analysis starts, M8 lets that worker finish and persists
  its result through M7 before releasing the sample buffer and upload slot.
- The host does not auto-run `clamscan`, even through stdin, because its
  [stdin implementation](https://github.com/Cisco-Talos/clamav/blob/main/clamscan/manager.c)
  writes its own plaintext temporary file. The in-memory EICAR test-signature
  check remains; other samples report first-pass `clamav_result=not_run`.
  Real M2 PE analysis and local YARA scanning continue to run.
- Deployments using the supplied `reverse_proxy/nginx.conf` must reload it to
  apply `proxy_request_buffering off` with upstream HTTP/1.1. A different reverse
  proxy must also stream request bodies; fixing the Python reader alone cannot
  control a separate proxy's disk buffering. See the
  [Nginx request-buffering documentation](https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_request_buffering).

- MalwareBazaar archives are protected with `infected`, which is the default.
- Archive payloads are extracted **in memory only**. The submission is rejected
  before anything is ingested when the archive has no file entry, an unsafe
  member name (`..\evil.exe`, `/etc/x`, `C:\x`), more than one executable
  candidate, an undecryptable payload, or a payload larger than 100 MiB after
  extraction. The console answers `400` with the rejection code, or `413` for
  `PAYLOAD_TOO_LARGE`.
- Only benign material belongs on a workstation. Use the EICAR test string or a
  generated benign PE fixture; never analyse live malware on the developer host.
- The dynamic stage reports `Sandbox not configured` unless `TRAC_CAPE_URL` is
  pointed at an isolated CAPEv2 lab. Nothing runtime is displayed until the
  sandbox actually returns telemetry.

## Run the M7 REST API (optional)

```powershell
$env:MODULE_SECRET = "<32+ byte secret>"
$env:USER_SECRET = "<32+ byte secret>"
$env:M1_INTAKE_URL = "http://127.0.0.1:8001"
.\.venv\Scripts\python.exe -m uvicorn m7_core.api.app:app --host 127.0.0.1 --port 8000
```

Interactive OpenAPI documentation is at `http://127.0.0.1:8000/docs`. M7 is the
only module that writes the database.

### M1 service authentication

Start M1 in a separate terminal from the same repository root, with the **same
`MODULE_SECRET` and `USER_SECRET` values as M7**:

```powershell
.\.venv\Scripts\python.exe -m uvicorn m1_ingestion.app:app --host 127.0.0.1 --port 8001
```

M1's sample endpoints require `Authorization: Bearer <token>`. Use an existing
account to obtain a user token from M7's JSON `POST /api/v1/auth/token` endpoint.
An authenticated admin can provision module tokens through
`POST /api/v1/auth/admin/module-token/{module_name}`; there is no public module
token issuer. The console's session cookie is separate from these service API
bearer tokens.

| Operation | User roles | Module service identities |
|---|---|---|
| M1 `POST /samples`, M7 `POST /api/v1/samples` | `analyst`, `admin` | M1, M7 |
| M1 `GET /samples/{vault_id}` (raw download) | `analyst`, `admin` | M1, M2, M3, M4, M5, M7 |
| M1 `GET /samples/{vault_id}/metadata` | `analyst`, `admin` | M1-M8 |

Missing, invalid, expired, or incomplete signed credentials return `401`; valid
identities outside the permitted roles/modules return `403`. Upload rejection
happens before reading sample bytes. Raw downloads are attachments, vault IDs
must be UUIDs, and M1 sample responses use `Cache-Control: no-store` and
`X-Content-Type-Options: nosniff`. M1 `/health` remains public.

M7 still forwards authorized uploads with its own signed M7 service token;
unauthorized callers cannot use it to bypass M1's upload policy. M1 retains
encrypted storage and deduplication. If M1 rejects M7's service authentication,
the proxy returns `502 M1_INTAKE_AUTH_FAILED`: check that the services share
their signing configuration. Upstream authentication response bodies are not
echoed to the caller.

When neither secret is set in development, services in the same checkout share
the existing ignored `.secrets` file. Separate checkouts/containers must receive
the same keys explicitly. Production mode requires provisioned secrets. M8's
in-process pipeline and its session login continue to work independently of
the M1 HTTP routes.

## Configuration

| Variable | Purpose | Default |
|---|---|---|
| `DATABASE_URL` | M7 database URI | `sqlite:///./trac_dev.db` |
| `VAULT_STORAGE_PATH` | Directory holding encrypted, defanged samples | `m1_ingestion/data/vault` |
| `VAULT_ENCRYPTION_KEY` | Fernet key for the vault | generated into `vault.key` |
| `TRAC_MAX_CONCURRENT_UPLOADS` | Maximum active uploads per M1/M7/M8 worker; positive integer, read at startup | `2` |
| `TRAC_UPLOAD_RECEIVE_TIMEOUT_SECONDS` | Total multipart receipt deadline after admission; positive finite seconds, read at startup | `120` |
| `TRAC_CAPE_URL` | CAPEv2 API base (`http://cape-host:8000` or `…/apiv2`); unset means the sandbox is skipped | unset |
| `TRAC_CAPE_TOKEN` | CAPEv2 API token, sent as `Authorization: Token <value>` | unset |
| `TRAC_CAPE_SNAPSHOT_REVERTED` | Operator attestation that the guest reverts to its clean snapshot after every task; without it a completed CAPE run still fails closed | unset |
| `MODULE_SECRET`, `USER_SECRET` | Shared M1/M7 JWT signing keys, also used by M8 session auth | `.secrets` file (refused in production) |
| `TRAC_BOOTSTRAP_ADMIN_PASSWORD` | Initial `admin` password when the users table is empty; does not reset an existing account | random password printed once to the server terminal |
| `TRAC_ENV`, `REQUIRE_DEPLOYMENT_SECRETS` | Fail closed unless secrets are provisioned | unset |
| `M1_INTAKE_URL` | M1 service M7 proxies sample uploads to; unset makes intake return 503 | unset |
| `M7_API_URL` | M7 API origin M6 calls; unset uses the server published in `contract/api/openapi.yaml` | that server |
| `M6_MODULE_TOKEN` | Bearer token M6 presents to M7 | minted locally by M7's module-token helper |
| `TRAC_ARCHIVE_PASSWORD` | ZIP password assumed for archives that arrive without one | `infected` (MalwareBazaar) |
| `TRAC_REPORTS_DIR` | Where generated PDF/HTML reports are written | `data/reports` |
| `TRAC_KNOWN_BAD_DB` | Known-bad hash corpus M5 consults for `threat_intel_match`; a missing or malformed file is treated as "no assertion", never as clean | `m5_detection/corpus/known_bad_hashes.json` |
| `TRAC_UI_HOST`, `TRAC_UI_PORT` | Console bind address when `--host`/`--port` are not given | `127.0.0.1`, `8088` |
| `TRAC_UI_ALLOWED_ORIGINS` | Comma-separated browser origins allowed to call the console API | the console's own origin |

Contract-declared settings are read from `contract/`, not duplicated in code: the
upload cap is `sample.size_bytes.maximum`, the API version is `info.version`, the
event version is `contract_version`, and the retry budget and failure states are
`failure.retry.max_attempts` and `failure.from_any`.

Building or vetting the CAPEv2 lab that `m3_dynamic` submits to - host isolation,
management-only API exposure, snapshot-reversion verification and the preflight
checks - is covered in [CAPE_LOCAL_LAB.md](CAPE_LOCAL_LAB.md).
The root and M8 DevOps Compose files pass the CAPE URL, token and snapshot
attestation to pipeline services; the attestation defaults to `false`. Compose
does not install or start the CAPE/KVM analysis host, which must be provisioned
and verified separately. `/api/health/sandbox` reports `safety_unverified` when
the CAPE API is online but snapshot reversion has not been attested.

`run.bat` wraps these commands in an interactive menu (`run.bat gate`,
`run.bat contract-test`, `run.bat ui`, `run.bat server`).

## Tests

```powershell
.\.venv\Scripts\python.exe -m pytest m1_ingestion\tests m2_static\tests m3_dynamic\tests m4_ioc\tests m5_detection\tests m6_response\tests m7_core\tests m8_ui_devops\tests -q
.\.venv\Scripts\python.exe -m unittest discover -s contract\tests -v
.\.venv\Scripts\python.exe contract\tools\check_all.py --repo-root .
```

The suite must finish without failures, the contract runner must report
`Ran 21 tests ... OK`, and the module gate must report `ok` for M1 through M8.
The module suite includes
`m3_dynamic/tests/test_cape_adapter.py`, which drives the CAPEv2 adapter through a
mocked HTTP transport (no sandbox, no credentials, nothing executed);
`m7_core/tests/test_real_pe_static.py`, which parses a generated benign PE32+
image (never executed) to prove the real `pefile` path; and
`m7_core/tests/test_zip_intake.py`, which covers the archive rejection rules.

Optional console browser checks use Node.js 20+, the Python `.venv` above, and
an installed Microsoft Edge (Windows) or Google Chrome (Linux/macOS):

```powershell
npm ci --prefix m8_ui_devops/tests/browser
npm test --prefix m8_ui_devops/tests/browser
```

These six checks start a disposable local console with its own SQLite database,
encrypted vault, reports directory, and a generated benign PE. They cover the
real login form, authenticated data loading, logout, expired sessions, and a
delayed response arriving after logout, and a real browser upload over 1 MiB
with temporary-file spooling forbidden. No sample is executed. For other local
setups, set `TRAC_TEST_PYTHON` to the Python executable and either
`TRAC_TEST_BROWSER_CHANNEL` (for example `chrome`) or
`TRAC_TEST_BROWSER_EXECUTABLE` to an installed Chromium browser executable.

An optional live reverse-proxy check requires local Nginx and OpenSSL executables:

```powershell
.\.venv\Scripts\python.exe m8_ui_devops/tests/browser/check_proxy_upload.py `
    --nginx "C:\tools\nginx\nginx.exe" --openssl "C:\tools\openssl.exe"
```

The check starts its own loopback-only Nginx with a temporary test certificate
and an isolated console. With harmless bytes only, it first reproduces body
spooling using the previous buffering setting, then verifies that the updated
template accepts both sized and chunked uploads without body-temp-file warnings.
It shuts down only its own processes and removes its temporary test data.

## Changing the contract
Additive changes bump the minor version (1.1.0); breaking changes need a major bump and agreement from all four owners. Update fixtures and tests in the same PR.

## Contract tooling

From the `contract/` directory:

```powershell
cd contract
..\.venv\Scripts\python.exe -m unittest discover -s tests -v
..\.venv\Scripts\python.exe tools\validate.py examples\valid_synthetic_trojan_record.json
cd ..
```

## Fixtures
All data is synthetic: documentation-range IPs (192.0.2.0/24), `.example` domains, and the standard EICAR test file hashes. No real malware is included.
