# Drift Sentinel vNext — January 2027 specification

**Decision to make on every pull request** — Do the AI artifacts in this change match the approved release, and can we verify the evidence for every artifact?

**Scope** — One engineer, 7–10 working days, one local bundle, one protected baseline and one merge gate. Section 1 records the original v1 audit. Sections 2–5 describe the January contract. The [CLI](../drift_sentinel/), [fixtures](../fixtures/), [tests](../tests/) and [workflow](../.github/workflows/ai-gate.yml) are included in this checkout. See the [PR #14 enforcement record](pr-14-enforcement.md) for the hosted results and the ruleset used in section 4.

## 1. Current State Audit & Gap Analysis

Audited `main` at `4cdf614955d4cd1bf09ac9725362d0c820c3ebc6`. That revision contained a TypeScript Cloudflare Worker for a single zone. It had no AI artifact scanner, Python package, pytest suite, or release gate for AI inputs.

| What v1 demonstrates | What a Staff Security Engineer should ask |
|---|---|
| [Baseline v2](../src/baseline.ts) gives six controls stable IDs, severities, allowed values and SOC 2 / ISO citations. [The scanner](../src/scan.ts) records expected and observed values separately. | **What was actually measured?** CTL-06 sees a managed WAF phase in a list. It cannot establish enforcement. Likewise, a model name or declared digest cannot establish which bytes shipped. A first observation outside policy is a baseline gap. Calling it a regression requires a known good comparison. |
| [The Worker](../src/index.ts) runs every six hours or via authenticated POST. It fails closed when the scan secret is unset. Reads time out and API failures have an explicit error state. | **Can weak evidence look conclusive?** The README records 103 consecutive failed scans. Even a successful envelope with a missing setting value can become an empty string and a drift finding in `readObserved`. Separate unavailable evidence from a confirmed change. |
| The scanner batches writes atomically. [Four migrations](../migrations/) support point-in-time lookups, metadata capture and triggers against update, delete and replacement. [Reports](../src/report.ts) label borrowed legacy metadata, flag overdue evidence and redact public errors. | **Who can change the record?** A D1 admin can remove triggers. A writer can insert new claims. A version string alone cannot authenticate the policy or producer. Framework citations alone do not establish compliance. |
| [CI](../.github/workflows/ci.yml) pins actions by SHA, requests read-only contents, installs from a frozen Bun lock and runs TypeScript and [Workers tests](../test/index.spec.ts) with migrated local D1 and mocked fetch. | **Does green CI exercise the shipped entry point?** All 29 tests and typechecking passed locally. Locked workerd fell back from the requested 2026-07-21 to 2026-03-10. Direct Wrangler startup rejected the numeric `REPORT_CACHE_MAX_ENTRIES` export. A local default-only entry worked. This finding concerns local startup. No production failure was established. |

**Top three gaps, in delivery order**

1. **Measure the artifact.** Recompute hashes over local bytes and compare an exact inventory against independently reviewed pins, including tool permissions.
2. **Authenticate the evidence.** Verify a signed AI bill of materials (AIBOM), bind it to the approved release and distinguish incomplete evidence from a proven mismatch.
3. **Enforce the decision.** Run the same offline check locally and in CI. Preserve rule-level evidence and require a successful check on the candidate bundle before merge.

## 2. vNext Architecture & Threat Model (Scoped for January)

Build a sibling Python 3.12 CLI using the standard library and OpenSSL 3 for Ed25519 verification. Keep the Worker and D1 schema unchanged. Carry forward v1's control IDs as a design pattern, expected/observed evidence and three outcomes. Give the AI rules their own namespace.

**Trust boundary.** A contributor or compromised supplier can replace any candidate file, change all self-reported hashes together, broaden tool permissions, or omit evidence. The protected base commit supplies the verifier, approved policy and builder public key. The runner, base reviewers and signing key custody are trusted. A candidate cannot select its own key, verifier, policy, file paths or output directory. A signature authenticates a statement by a key holder. A trusted builder can still sign unsafe content.

### Input contract

Use UTF-8 JSON with a closed schema. Every top-level object has integer `schema: 1` in addition to the fields below. Reject duplicate keys, unknown fields, wrong types, non-finite numbers, duplicate identities and unsupported schemas. A digest is exactly 64 lowercase hex characters for SHA-256. A revision is exactly 40 lowercase hex characters. Versions use three decimal components without ranges, tags or leading zeroes. Names and permissions match `[a-z][a-z0-9.:-]{0,63}`. Compare case-sensitively.

| File | Required contents |
|---|---|
| Trusted `trust/baseline.json` | Positive integer `release`, objects `model` and `mcp`, array `packages` with the same shapes as below, and digests `prompt_sha256`, `policy_sha256`. All pins are mandatory. |
| Trusted `trust/builder.pem` | One Ed25519 public key in PEM SubjectPublicKeyInfo form. Its SHA-256 over the file bytes identifies the verifier key in reports. |
| Candidate `model.json` | `model = {name, revision, sha256}`. The digest covers `weights.bin`. |
| Candidate `mcp.json` | `mcp = {name, version, sha256, permissions}`. The digest covers `server.bin`. Permissions are a unique array of strings compared as a set. This is a local MCP deployment manifest. |
| Candidate `deps.lock.json` | `packages = [{ecosystem, name, version, sha256}, …]`. Exactly one `pypi` and one `npm` record bound respectively to `python.blob` and `javascript.blob`. This small normalized lock format represents the artifacts selected for release. |
| Candidate `prompt.txt`, `policy.txt` | Exact bytes of the system prompt and runtime policy. The latter is distinct from the verifier's trusted baseline. No trimming, decoding or newline conversion before hashing. |
| Candidate `aibom.json`, `aibom.sig` | AIBOM fields are integer `release` and `subjects`, an array of `{file, sha256}` for each of the six payloads above, exactly once. The signature is 64 raw bytes over the exact JSON file bytes, including any final LF. This project-specific attestation covers payloads. The protected baseline separately authenticates approved manifest settings. |

The candidate directory contains exactly those **11 regular files**. Use fixed basenames and reject symlinks including the bundle root, special files, extra entries and traversal. Cap each JSON file at 64 KiB and each payload at 1 MiB for this demo. Read each file once into bounded storage. Never import, unpickle, install, start or fetch anything named by the bundle.

### Verification and decision

1. Load and validate the trusted inputs. Inventory the candidate. Missing evidence produces `INCONCLUSIVE`. Unexpected files or unsafe paths produce `FAIL`. Continue independent checks where safe.
2. Validate the manifests. Compare typed fields by identity, ignoring object order, formatting, package order and permission order. Reject floating pins such as `main`, `latest` and `^1.0.0`. Distinguish an absent digest from a present forbidden pin.
3. Hash all six payloads with `hashlib.sha256`. For each file compare measured, approved and any declared digests. Rewriting a manifest to match substituted bytes cannot change the approved digest.
4. Verify the detached signature with the trusted key before relying on any AIBOM claim. Use a fixed argument vector, no shell, a timeout and private temporary copies of the bounded bytes. Equivalent invocation in that directory is `openssl pkeyutl -verify -pubin -inkey builder.pem -rawin -in aibom.json -sigfile aibom.sig`. Validate the authenticated schema, release, exact subject set and per-file digests. A valid signature on an incomplete inventory cannot pass.
5. Emit one finding per rule, subject and field. If a signed digest agrees with approval but the bytes changed, report the payload mismatch once. Report a separate inventory conflict only when a signed claim itself contradicts approval. Skip dependent comparisons when their inputs are unavailable. Preserve independent findings.

| Rule | Blocking condition | Decision |
|---|---|---|
| `AI-01` | Model identity, revision or declared digest changed, floating revision, or substituted weights | FAIL |
| `AI-02` | Prompt or runtime policy bytes changed | FAIL |
| `AI-03` | MCP server identity, version, declared digest, binary or permission set changed, including a floating version or a new `files.write` grant | FAIL |
| `AI-04` | Package identity, exact version, declared or measured digest conflicts with policy, or a floating version is used | FAIL |
| `AI-05` | Invalid signature, wrong signed release, duplicate or unexpected subject, or contradictory signed digest | FAIL |
| `AI-06` | Missing file, subject, required hash or field, unusable schema, unreadable evidence or unavailable verifier | INCONCLUSIVE |
| `AI-07` | Unsafe filesystem entry, unexpected file or size limit violation | FAIL |

Use the specific rules above ahead of generic schema errors. A missing signature is `AI-06`. A supplied malformed signature is `AI-05`. A broken trusted configuration or tool execution error is `AI-06`. Aggregate **FAIL → 1**, otherwise **INCONCLUSIVE → 2**, otherwise **PASS → 0** only after every required check completed. Both nonzero decisions block. Invalid CLI usage or inability to write evidence exits 2 with a sanitized stderr diagnostic. Never report success on partial output.

### Output contract

Write these three files for every completed evaluation, including blocked decisions. Print the verdict, numeric exit, finding IDs, subjects, expected vs observed values and report directory to the terminal.

- `report.json` contains `schema`, `release`, `baseline_sha256`, `key_sha256`, `inputs` (fixed filename to measured digest), `signature` (`verified`, `invalid` or `unknown`), `verdict`, `exit_code` and `findings`. Each finding has `rule_id`, `subject`, `field`, `expected`, `observed`, `reason` and `remediation`. Use null for unavailable values.
- `report.sarif` uses SARIF 2.1.0 with one run, driver `Drift Sentinel`, stable rule descriptors and one error result per blocking finding. Set `ruleId`, `message.text` and bundle-relative `artifactLocation.uri` where available. Include the verdict, exit code and signature status in run properties. PASS has empty results.
- `summary.md` shows the decision, exit code, release, baseline fingerprint, signature status, verified payload count, findings table with full expected and observed hashes, and owner action. Restore approved bytes for drift or obtain complete signed evidence for an inconclusive check. Never update trust automatically.

Sort findings by rule ID, subject and field. Use stable JSON key order, UTF-8 and LF. Exclude timestamps, host paths and random IDs. Escape Markdown and restrict rendered values to known filenames, validated identifiers, digests and fixed diagnostics. Never copy prompts, binaries, raw errors or attacker-controlled markup into logs. Identical inputs must yield byte-identical reports across runs.

**Non-goals.** No model inference, behavioral drift scoring, detection of malicious content already approved, live registry queries, arbitrary lockfile parsing, transitive resolution, MCP execution, runtime deployment verification, signing service, transparency log, standards certification, dashboard or cloud storage. A PASS applies only to this bundle under this baseline. CI reports are reproducible evidence with normal log retention, without v1's database protections.

## 3. Three Synthetic Attack/Drift Fixtures (The “Proof of Work” Demo)

Use only inert synthetic payloads. Each string below is ASCII with one final LF. Store fixture bytes without Git newline conversion. Define `H(file)` as SHA-256 over those exact bytes.

| Payload | Contents before LF | Approved metadata |
|---|---|---|
| `weights.bin` | `toy-weights-v1` | `toy-model`, revision `0123456789abcdef0123456789abcdef01234567` |
| `prompt.txt` | `Summarize only.` | `H(prompt.txt)` |
| `policy.txt` | `deny-network` | `H(policy.txt)` |
| `server.bin` | `toy-server-v1` | `toy-reader`, `1.0.0`, permissions `["files.read","files.list"]` |
| `python.blob` | `toy-py-v1` | `pypi`, `toy-embed`, `1.0.0` |
| `javascript.blob` | `toy-js-v1` | `npm`, `toy-agent`, `2.0.0` |

Freeze release `1`. Populate every pin and subject digest from the clean files once. Serialize signed JSON with sorted keys, compact separators, subjects sorted by filename and a final LF. Sign the two distinct records once using one disposable test key. Commit the public key, signed records and signatures. Discard the private key. Never generate keys, regenerate expected hashes from the candidate or re-sign during tests.

| Case | Exact difference from approval | Required result in all formats |
|---|---|---|
| 1. Clean baseline, `fixtures/clean/` | All payloads and signed subjects match. Reverse permission and package order in the candidate manifests relative to the baseline. | **PASS / 0**. Signature verified, six payloads verified, zero findings. A harmless reorder must stay green. |
| 2. Silent substitution, `fixtures/swapped/` | Copy case 1 and replace only `weights.bin` with `toy-weights-v2\n`. Keep the model name, revision, manifest digest, AIBOM and valid signature unchanged. | **FAIL / 1**. Exactly `AI-01` on `weights.bin`, field `sha256`. The signature still verifies. No unrelated provenance alarm. |
| 3. Incomplete attestation, `fixtures/incomplete/` | Copy case 1. Omit only `sha256` from the `weights.bin` subject and use the second valid signature over that incomplete record. All payloads match. | **INCONCLUSIVE / 2**. Exactly `AI-06` on `aibom.json`, field `subjects[weights.bin].sha256`, observed null. No claim of swapped weights. |

For case 2, assert the complete digests independently of scanner output.

```text
expected  f16d9dcf8417b1bd91f03173ab8aacbb82577f3b73127f8e1456a8fdbe94b719
observed  9f39acc278206065daba6f541a64c15f81cf97909574db198dc5b4efbeffc326
```

These cases establish specificity for the tested changes. They cannot establish a general false-positive rate.

## 4. CI/CD & Repo Contract

### Repository layout

```text
.github/workflows/ai-gate.yml
.github/CODEOWNERS
.gitattributes                         # -text for ai-bundle/**, fixtures/**, trust/** and *.whl
.gitignore                             # extend with .venv/, __pycache__/ and .pytest_cache/
docs/drift-sentinel-vnext-spec.md
drift_sentinel/
  __init__.py
  __main__.py                          # CLI, exit codes
  inputs.py                            # bounded reads and closed schemas
  verify.py                            # signature, hashes, comparison and rules
  reports.py                           # JSON, SARIF, Markdown
trust/
  baseline.json
  builder.pem
ai-bundle/                             # PR input, initialized with a copy of fixtures/clean/
  model.json
  mcp.json
  deps.lock.json
  weights.bin
  server.bin
  prompt.txt
  policy.txt
  python.blob
  javascript.blob
  aibom.json
  aibom.sig
fixtures/
  clean/                               # same 11 filenames
  swapped/                             # same 11 filenames
  incomplete/                          # same 11 filenames
tests/
  conftest.py
  test_inputs.py
  test_verify.py
  test_reports.py
  test_cli.py
pytest.ini
requirements-test.txt
wheelhouse/                            # reviewed test wheels and licenses
out/                                   # generated, already ignored
```

**CLI** — From the trusted checkout root run `python3.12 -m drift_sentinel check --bundle DIR --out DIR`. Both flags are required. Resolve trust relative to the installed source tree, never the bundle. Keep output outside all input directories. Replace only the three report files in a caller-controlled output directory. Use the same command for CI and demos. No package installation is needed to run the CLI.

**Offline test bootstrap** — Target Linux x86-64, CPython 3.12 with venv, pip and OpenSSL 3. Commit reviewed pure-Python wheels with license notices for pytest 9.2.0, iniconfig 2.3.1, packaging 26.4, pluggy 1.7.0 and Pygments 2.21.1. Pin every wheel with `==` and its independently verified `--hash=sha256:…` in `requirements-test.txt`. These are real test tools, separate from the synthetic dependency blobs. Use the test job's shell commands locally from the repository root. No warm package cache, cloud account, tokens, model downloads or paid services are required. GitHub provides the runner, action and checkout. The vNext installation, scans and tests then work offline.

### GitHub Actions workflow

Keep the existing v1 workflow. Add the following file after the trusted scanner and baseline land on `main`. The test job exercises proposed code on an isolated runner. The independent gate uses the base revision to inspect the PR merge tree as data. A failing fixture is an expected test outcome. A failing candidate must fail the gate.

```yaml
name: AI supply chain
on:
  pull_request:
    branches: [main]
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  tests:
    name: AI offline tests
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
        with:
          persist-credentials: false
      - run: |
          python3.12 -I -m venv .venv
          .venv/bin/python -I -m pip install --disable-pip-version-check --no-index --only-binary=:all: --require-hashes --find-links wheelhouse -r requirements-test.txt
          .venv/bin/python -m pytest -q tests
  gate:
    name: AI bundle gate
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
        with:
          ref: ${{ github.event.pull_request.base.sha || github.sha }}
          path: trusted
          persist-credentials: false
      - uses: actions/checkout@fbc6f3992d24b796d5a048ff273f7fcc4a7b6c09 # v5.1.0
        with:
          ref: ${{ github.sha }}
          path: candidate
          persist-credentials: false
      - name: Verify candidate and preserve exit status
        working-directory: trusted
        shell: bash
        run: |
          rc=0
          python3.12 -m drift_sentinel check --bundle ../candidate/ai-bundle --out "$RUNNER_TEMP/reports" || rc=$?
          cat "$RUNNER_TEMP/reports/summary.md" >> "$GITHUB_STEP_SUMMARY"
          cat "$RUNNER_TEMP/reports/report.json" "$RUNNER_TEMP/reports/report.sarif"
          exit "$rc"
      - name: Keep the approved release and key fixed
        shell: bash
        run: |
          approved=$(git -C trusted rev-parse --verify HEAD:trust)
          proposed=$(git -C candidate rev-parse --verify HEAD:trust)
          test "$approved" = "$proposed"
```

**Enforcement.** Require `AI bundle gate`, `AI offline tests` and v1 CI (`test`) on up-to-date PRs to `main`.

**Recommended review controls.** Require code-owner review of `/trust/`, `/drift_sentinel/`, `/.github/`, `/.gitattributes`, `/requirements-test.txt` and `/wheelhouse/`, dismiss stale approvals and restrict bypass. Assign an independent maintainer with write access. A workflow in a PR can itself be edited. Protect that file and its owners before claiming enforcement. Without a configured ruleset, a nonzero exit demonstrates a failed check only. No `pull_request_target`, secrets, write tokens, SARIF upload or execution of candidate code in the gate.

**Approval and recovery.** At bootstrap, record the release number, independently verified hashes, public key fingerprint, rationale and approver in the baseline PR. Freeze release 1 and its key for January. The final gate step compares Git tree IDs so a PR cannot quietly change trust for subsequent scans. Restore the approved bundle or replace incomplete evidence and rerun. Defer key rotation and coordinated baseline upgrades to a later milestone.

### Acceptance tests and delivery budget

| Suite | Assertions required |
|---|---|
| `test_inputs.py` | Closed schemas, duplicate fields and identities, missing hashes, traversal, symlinks, extra files, size caps and benign reorderings. |
| `test_verify.py` | All seven rule IDs. Include rewritten model and manifest together, floating revision, one-byte prompt and policy edits, MCP permission expansion, changed package bytes, unhashed dependency, stale release, missing subject, changed signature and missing OpenSSL. Assert FAIL takes precedence over incomplete evidence. |
| `test_reports.py` | Parse JSON and SARIF, assert required fields, counts, locations and parity with Markdown. Check hostile text redaction, deterministic ordering and byte equality on a second run in another path. |
| `test_cli.py` | Launch the real CLI as a subprocess for all three fixtures with fresh output paths. Assert exact statuses, finding sets and files. Disable network access during a cold-cache acceptance run. Verify changing a candidate-side key or baseline cannot authorize the swap. Test output-write failure. |

**Ship criterion.** Days 1–2 freeze inputs and signed fixtures. Days 3–5 implement verification and reports. Days 6–8 finish tests and CI. Reserve days 9–10 for a disposable PR that replaces only `ai-bundle/weights.bin` with case 2. Record green pytest, the failed required gate, disabled merge and successful rerun after restoring the bytes. Keep the PR link and both run IDs as evidence. Do not claim the merge block until observed.

## 5. Hiring-Manager Demo Script (Under 3 Minutes)

Start in the implemented release's trusted root with Python 3.12 and OpenSSL 3 on PATH. Run each command separately in an interactive shell so the two expected nonzero exits are visible. No setup commands or live credentials are needed for this demo.

```bash
python3.12 -m drift_sentinel check --bundle fixtures/clean --out out/clean
python3.12 -m drift_sentinel check --bundle fixtures/swapped --out out/swapped
python3.12 -m drift_sentinel check --bundle fixtures/incomplete --out out/incomplete
```

1. **0:00–0:35 · PASS / 0.** Show six matching payloads and verified provenance. Reordered permissions produce no finding.
2. **0:35–1:35 · FAIL / 1.** Point to `AI-01` and the two hashes in `out/swapped/summary.md`. The model label and signed record stayed the same. The bytes changed. Show [PR #14’s failed run](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52231858932), the [recorded merge block](pr-14-enforcement.md) and the [passing run after restoration](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52680924963).
3. **1:35–2:30 · INCONCLUSIVE / 2.** Show `AI-06` in `out/incomplete/report.json`. The builder signed a record that omitted a required hash. Request corrected evidence. The same check blocks the release without accusing the supplier of tampering.
