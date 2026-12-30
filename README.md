# Drift Sentinel

[![CI](https://github.com/joseruiz1571/drift-sentinel/actions/workflows/ci.yml/badge.svg)](https://github.com/joseruiz1571/drift-sentinel/actions/workflows/ci.yml)

## vNext · Offline AI release gate

**GitHub blocked [PR #14](https://github.com/joseruiz1571/drift-sentinel/pull/14) after a one-byte change to synthetic model weights.** The model revision stayed the same, the inventory signature still verified, and both test suites passed. Drift Sentinel hashed the proposed weights and caught the mismatch against the approved release.

| PR #14 | AI bundle gate | Offline tests | v1 CI |
|---|---|---|---|
| Swapped weights | [Failed · `AI-01`](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52231858932) | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52231858932/job/161521299968) | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52231858985) |
| Approved weights restored | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52680924963) | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52680924963/job/163034552472) | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52680924937) |

The test PR closed without merging. [Review the two commits, required checks and GitHub’s recorded merge decision](docs/pr-14-enforcement.md).

### Reproduce the decision offline

Try the three synthetic bundles from a **trusted checkout** on Linux with Python 3.12 and OpenSSL 3. The CLI needs no package installation, network, credentials or running Worker. Run each command separately. The last two deliberately return nonzero.

```bash
python3.12 -m drift_sentinel check --bundle fixtures/clean --out out/clean
python3.12 -m drift_sentinel check --bundle fixtures/swapped --out out/swapped
python3.12 -m drift_sentinel check --bundle fixtures/incomplete --out out/incomplete
```

| Bundle | Decision | Evidence |
|---|---|---|
| Clean | PASS · 0 | All six payloads match the approved pins and signed inventory. |
| Swapped | FAIL · 1 | `AI-01` detects different weight bytes under an unchanged label and valid signature. |
| Incomplete | INCONCLUSIVE · 2 | `AI-06` detects a missing weight hash in an authentic inventory. |

Each run writes `summary.md`, `report.json` and SARIF 2.1.0 `report.sarif`. Approval covers these files under this baseline. It says nothing about model behavior or which artifact a running service loaded. The test signing key was discarded.

### Run the Python tests offline

The [wheelhouse](wheelhouse/) contains pytest and its dependencies with licenses inside each wheel. Use Python 3.12 with venv and pip from the repository root.

```bash
python3.12 -I -m venv .venv
.venv/bin/python -I -m pip install --disable-pip-version-check --no-index --only-binary=:all: --require-hashes --find-links wheelhouse -r requirements-test.txt
.venv/bin/python -m pytest -q tests
```

### How the merge gate works

The [workflow](.github/workflows/ai-gate.yml) uses the **base commit’s verifier, policy and public key** to check the proposed [AI bundle](ai-bundle/). A separate runner tests the proposed code. The gate also rejects changes to the trusted file tree. The `main` ruleset requires `AI bundle gate`, `AI offline tests` and v1’s `test` job.

See the [January specification](docs/drift-sentinel-vnext-spec.md) for the threat model, input contract and rollout guidance.

## v1 · Cloudflare zone monitoring

**In plain words.** Every six hours this checks six security settings on a website I own and writes what it finds to a table that rejects changes to past rows. From the first scan on August 11, 2026, three of the six failed, and they kept failing in every scan for nearly six weeks. I fixed them on September 19, and the failing reports and the passing ones are all still open for anyone to read.

Drift Sentinel is a Cloudflare Worker that scans one zone (eggrollindex.com) against a six-control security baseline, writes each verdict as an append-only D1 row, and serves a public compliance report. Append-only evidence matters because a later change — to the zone, the scanner, or the story someone tells — cannot rewrite what the system asserted at a given time; "was this zone compliant on this date?" is answered by a row, not a memory.

[![HTML compliance report](docs/report.png)](https://drift-sentinel.builtbyjrv.workers.dev/report?format=html)

Live reports:

- [HTML report](https://drift-sentinel.builtbyjrv.workers.dev/report?format=html)
- [JSON report](https://drift-sentinel.builtbyjrv.workers.dev/report)

## Before and after

- **Before** (baseline gaps on this zone, never a prior good state): [`/report?asof=2026-09-19T13:00:00Z`](https://drift-sentinel.builtbyjrv.workers.dev/report?asof=2026-09-19T13:00:00Z)
- **After** (post-remediation scan `2026-09-20T06:00:17.501Z`, all six controls pass): [`/report?asof=2026-09-20T06:01:00Z`](https://drift-sentinel.builtbyjrv.workers.dev/report?asof=2026-09-20T06:01:00Z)
- **A gap** (October 20 to November 14, 2026: 103 scans in a row recorded an error for every control, because Cloudflare rejected the Worker's API token. The report shows an error for a check it could not make, never a pass): [`/report?asof=2026-11-01T00:01:00Z`](https://drift-sentinel.builtbyjrv.workers.dev/report?asof=2026-11-01T00:01:00Z)

## Architecture

```mermaid
flowchart TD
  cron["Cron every 6 hours"] --> scan["Scan engine"]
  post["POST /scan with SCAN_SECRET"] --> scan
  scan --> api["Cloudflare API<br/>settings, dnssec, rulesets"]
  scan --> baseline["Six-control baseline"]
  scan --> d1["D1 snapshots<br/>append-only triggers"]
  d1 --> report["GET /report<br/>JSON, HTML, ?asof="]
```

The Worker serves its [live report](https://drift-sentinel.builtbyjrv.workers.dev/report?format=html) on the Cloudflare Free plan. A cron trigger (`0 */6 * * *`) starts after deploy; the first scheduled scan runs at the next 6-hour UTC boundary.

## Threat model

`/report` is public on purpose. It discloses zone settings that are already observable from outside (TLS minimum, HTTPS redirect, security level, browser check, DNSSEC, whether a managed WAF phase exists). It does not disclose raw Cloudflare API error text, tokens, or account credentials. `POST /scan` is protected by a required `SCAN_SECRET` compared in constant time; an unset secret fails closed with 503. The cron path scans without that secret. A D1 admin can still drop the append-only triggers.

## Non-goals

- Alerting
- Multiple zones
- Hash-chained or signed evidence
- Risk exceptions

## Control baseline

**Six controls**, all Free-plan auditable:

| ID | Control | Expected | Severity | Citation |
|---|---|---|---|---|
| CTL-01 | Minimum TLS version | 1.2+ | HIGH | SOC 2 CC6.7; ISO 27001 A.8.24 |
| CTL-02 | Always Use HTTPS | on | HIGH | SOC 2 CC6.7; ISO 27001 A.8.24 |
| CTL-03 | Security level | medium+ | MEDIUM | SOC 2 CC6.6; ISO 27001 A.8.9 |
| CTL-04 | Browser integrity check | on | LOW | SOC 2 CC6.6; ISO 27001 A.8.23 |
| CTL-05 | DNSSEC | active | MEDIUM | SOC 2 CC6.6; ISO 27001 A.8.20 |
| CTL-06 | Managed WAF phase | listed | HIGH | SOC 2 CC6.6; ISO 27001 A.8.20, A.8.23 |

CTL-06 checks for the managed-firewall phase in the zone ruleset listing. It does not verify which managed rules execute on a request.

Every control maps to specific Cloudflare APIs (settings, dnssec, rulesets). Drift is detected by comparing observed values against `allowed` values in the baseline.

The three findings recorded before remediation on September 19, 2026 — minimum TLS 1.0 (CTL-01), Always Use HTTPS off (CTL-02), and DNSSEC disabled (CTL-05) — were never compliant on this zone. They are baseline gaps, not drift from a prior good state.

New scans capture the baseline version, control label, severity, and citation with each observation. Legacy rows, written before that, have none. The report fills a legacy row's name, severity and citation from the current baseline only when the expected values the row recorded match that control exactly, marks those fields with a dagger, and says so under the table. The September 19 scan matches on all six controls. Rows are never changed: the JSON report carries `metadata_source` (`recorded`, `baseline` or `unavailable`) for each control, and a row the baseline cannot vouch for reads "Not recorded". A report for `?asof=` says it is historical and gives the requested time and the scan time. Reports mark scans older than six hours plus a 30-minute grace period as overdue. Historical queries assess age at the requested time, capped at the present. Scan IDs include the timestamp and a random UUID.

## Data model

### Snapshots table (D1)

```sql
CREATE TABLE snapshots (
  id TEXT PRIMARY KEY,
  scan_id TEXT,          -- unique identifier per scan run
  scan_timestamp INTEGER, -- unix milliseconds (indexed for ?asof queries)
  control_id TEXT,
  observed TEXT,         -- what the API returned
  expected TEXT,         -- baseline allowed values (comma-separated)
  status TEXT,           -- pass | drift | error
  detail TEXT,           -- error reason if status=error
  created_at INTEGER
);
```

**Append-only constraint:** `0002_append_only.sql` installs `BEFORE UPDATE` and `BEFORE DELETE` triggers on `snapshots`. That is not enough: `INSERT OR REPLACE` / `REPLACE INTO` overwrite an existing primary key without firing those triggers and without raising an error. `0003_block_replace.sql` adds a `BEFORE INSERT` trigger that `RAISE(ABORT)` when `NEW.id` already exists. New scans INSERT rows; UPDATE, DELETE, and REPLACE are rejected by the database. Limit: someone with D1 admin access can still drop the triggers. This design:

- Preserves the audit trail (every decision is a row)
- Enables point-in-time queries (`?asof=`)
- Prevents accidental data loss
- Makes the evidence chain auditable

## API examples

### Trigger a scan

```bash
curl -X POST -H "Authorization: Bearer $SCAN_SECRET" https://drift-sentinel.builtbyjrv.workers.dev/scan
```

`/scan` is POST-only (GET returns 405) — a GET endpoint that writes evidence rows would let any crawler burn subrequest quota and pollute the audit trail. `SCAN_SECRET` is required: if it is unset or empty, `POST /scan` returns 503 and writes nothing. A missing or wrong bearer token returns 401. The cron trigger scans without a secret.

Returns:

```json
{
  "scan_id": "scan-1723391400000",
  "results": [
    {
      "id": "CTL-01",
      "name": "Minimum TLS version",
      "observed": "1.3",
      "expected": ["1.2", "1.3"],
      "status": "pass",
      "severity": "high",
      "citation": "SOC 2 CC6.7; ISO 27001 A.8.24"
    }
  ]
}
```

### Latest compliance report (JSON)

```bash
curl https://drift-sentinel.builtbyjrv.workers.dev/report
```

`/report` is cached in the Worker isolate for about 60 seconds so repeated hits do not each cost D1 reads. The cache key is the report identity (`latest` or a parsed `?asof=` timestamp, plus `html`/`json`), not the raw URL, so extra query parameters cannot force a miss. The map is capped at 64 entries (LRU). Point-in-time (`?asof=`) responses for a past timestamp are cached for 24 hours, because that evidence cannot change. Cloudflare's Cache API is documented as functional on custom domains and Pages Functions, not as a guarantee on `*.workers.dev`, which is where this Worker is served.

### Compliance report as HTML

```bash
curl https://drift-sentinel.builtbyjrv.workers.dev/report?format=html
```

Renders a readable table with status summary, per-control results, and framework citations. See the [live HTML report](https://drift-sentinel.builtbyjrv.workers.dev/report?format=html).

### Point-in-time query

```bash
curl "https://drift-sentinel.builtbyjrv.workers.dev/report?asof=2026-08-12T06:00:00Z"
```

Returns the compliance state as of that timestamp (the latest scan on or before that time). The lookup uses `idx_scans_timestamp` (`scan_timestamp DESC`) with `WHERE scan_timestamp <= ? ORDER BY scan_timestamp DESC LIMIT 1`, then loads that scan's rows via `idx_scan_id`. It does not scan the full table.

## Token hygiene

**Read-only API token:**

- Exact Cloudflare permission names, scoped to the single zone (eggrollindex.com): **Zone Settings Read**, **DNS Read**, **Zone WAF Read**
- Stored via `wrangler secret put CF_API_TOKEN` (never committed)
- `wrangler whoami` checks Wrangler's OAuth login, not this API token. Confirm the token by a successful authenticated `POST /scan` that returns observed values.
- No literal token appears in code (read from the Worker secret binding)
- A leaked token cannot change zone settings (read-only, one zone)

**Scan trigger secret** (required for `POST /scan`):

- `wrangler secret put SCAN_SECRET` — `Authorization: Bearer <SCAN_SECRET>`
- Local dev: copy `.dev.vars.example` to `.dev.vars` (gitignored)

**Zone ID** (public):

- `838bd540f4c21f053378ea01854d9363` (eggrollindex.com)
- Not secret; publicly derivable from DNS

## Governance rationale

Why append-only evidence?

Standard compliance monitoring tunes thresholds on a Tuesday, and the policy the board approves on Wednesday is a different thing than what the system ran last Monday. Append-only snapshots create a documented loop: the system asserts what is true; the assertion is auditable; the assertion binds the evidence trail. If someone asks "was this zone compliant on July 15th?" the answer comes from a row, not a memory.

Drift Sentinel is that pattern applied to zone configuration: **declared state → scan → evidence → report**. Every step is reversible via the query interface. The cron-scanned results are not scrubbed, not aggregated away, not even summarized — they are rows in a table. That is the difference between monitoring and audit readiness.

## At scale: what breaks

This design is validated for a single zone (eggrollindex.com) on Cloudflare's Free plan. Current constraints:

- **Subrequests:** A scan makes 6 outbound API calls (one per control). The Free plan limit is **50 subrequests per invocation**, not per minute. A 6-hour cron stays well inside that per-request cap.
- **D1:** About 6 rows per scan, 4 scans/day ≈ 24 rows written/day. Free-plan D1 allows **5 million rows read/day**, **100,000 rows written/day**, **5 GB** account storage and **500 MB** per database. Row count per table is unlimited except by those storage limits. Daily read/write limits reset at 00:00 UTC.
- **Query latency:** `?asof=` uses the `scan_timestamp` index (`idx_scans_timestamp`) plus `idx_scan_id`. It is not a full-table scan.
- **Multiple zones:** Not implemented. Would need a zone parameter and either a loop or parallel Workers.

Pages Functions bind the same D1 product and the same daily row limits, so moving this Worker to Pages does not raise the D1 cap. If a D1 limit is the constraint, archive old snapshots or upgrade the Workers plan.

## Deployment

`wrangler.jsonc` already names the Worker, the D1 binding (`DB` / `drift-sentinel`), the zone/account vars, and the cron (`0 */6 * * *`). There is no `migrations` key; Wrangler uses the default `./migrations` directory.

1. Fork or clone this repo
2. Install dependencies: `bun install`
3. Authenticate Wrangler: `bunx wrangler login`
4. Create a read-only API token (profile → API Tokens) with **Zone Settings Read**, **DNS Read**, and **Zone WAF Read**, scoped to one zone
5. Store secrets: `bunx wrangler secret put CF_API_TOKEN` and `bunx wrangler secret put SCAN_SECRET`
6. If you need a new database: `bunx wrangler d1 create drift-sentinel`, then put the returned `database_id` in `d1_databases[0].database_id`
7. Apply all pending migrations before deploying the Worker: `bunx wrangler d1 migrations apply drift-sentinel --remote`
   (`0001_snapshots.sql`, then `0002_append_only.sql`, then `0003_block_replace.sql`, then `0004_baseline_metadata.sql`)
8. Deploy: `bunx wrangler deploy`
9. The cron trigger starts after deploy; the first scheduled scan runs at the next 6-hour UTC boundary. Or trigger one immediately:

    ```bash
    curl -X POST -H "Authorization: Bearer $SCAN_SECRET" https://<your-subdomain>.workers.dev/scan
    curl https://<your-subdomain>.workers.dev/report
    ```

## Tests

`bunx vitest run` — the suite runs inside the Workers runtime via `@cloudflare/vitest-pool-workers`: real D1 (migrations applied per test file), the Cloudflare API mocked at the fetch layer. Covers routing; scan auth (401, fail-closed 503, correct token, cron); drift, API-error, and fetch-timeout paths; snapshot persistence; append-only UPDATE/DELETE/REPLACE rejection; point-in-time queries; HTML escaping and `lang="en"`; `/report` hardening headers and error-detail redaction; and `/report` caching (TTL, extra query params sharing one entry, 64-entry bound).

## Repository

- **License:** MIT
- **Framework coverage:** SOC 2 CC6.x, ISO 27001 Annex A.8
- **Code:** TypeScript. No runtime dependencies. Zone reads use `fetch()` against the Cloudflare HTTP API; there is no Cloudflare SDK.
- **Evidence:** Append-only D1 snapshots, point-in-time queryable

---

**Author:** Jose Ruiz-Vazquez | Controlled Vocabulary
