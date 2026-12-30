# How Drift Sentinel blocked a model weight swap

[PR #14](https://github.com/joseruiz1571/drift-sentinel/pull/14) replaced synthetic model weights while keeping the approved model name, revision and signed inventory. **GitHub blocked the merge even though both test suites passed.** Restoring the original bytes cleared the only failing required check. The PR closed without merging on December 30, 2026.

## Inspect the change

The [swap commit](https://github.com/joseruiz1571/drift-sentinel/commit/d4c6dbdbea733cbbb094ea36eb599d36d450cb3c) changed a single byte in `ai-bundle/weights.bin`, from `toy-weights-v1` to `toy-weights-v2`. Both files end in a newline. The [restoration commit](https://github.com/joseruiz1571/drift-sentinel/commit/64bce1722aea8bcd6e6485d8784055e3edd444b0) reversed that change. That is why the closed PR shows zero files changed.

The Ed25519 signature authenticated the inventory, which still described the approved bytes. The [gate](../.github/workflows/ai-gate.yml) used the verifier, baseline and public key from [base commit `17a2683`](https://github.com/joseruiz1571/drift-sentinel/commit/17a26830119daa3aff6fa260927c88d3f4e57137) to check the proposed bundle. Recomputing SHA-256 exposed the substitution.

| Weight bytes | SHA-256 |
|---|---|
| Approved and restored | `f16d9dcf8417b1bd91f03173ab8aacbb82577f3b73127f8e1456a8fdbe94b719` |
| Swapped | `9f39acc278206065daba6f541a64c15f81cf97909574db198dc5b4efbeffc326` |

## Verify the decision

| GitHub Actions evidence | Swapped · `d4c6dbd` | Restored · `64bce17` |
|---|---|---|
| AI supply chain workflow | [Failed run 52231858932](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52231858932) | [Passing run 52680924963](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52680924963) |
| AI bundle gate | [Failed · exit 1](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52231858932/job/161521300268) | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52680924963/job/163034552589) |
| AI offline tests | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52231858932/job/161521299968) | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52680924963/job/163034552472) |
| v1 CI (`test`) | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52231858985/job/161521300012) | [Passed](https://github.com/joseruiz1571/drift-sentinel/actions/runs/52680924937/job/163034552490) |

1. **Detection, December 28.** The verifier reported `AI-01` on the weight digest. The Python suite checked the verifier against fixed fixtures. The v1 suite checked the Worker. Only the gate evaluated the proposed release bundle. At this point the failing job was optional.
2. **Enforcement, December 30.** Ruleset `30863671` made all three checks mandatory on `main` and required an up-to-date branch. On the same swapped commit, GitHub reported `mergeStateStatus: BLOCKED`. Only the bundle gate failed.
3. **Recovery, December 30.** All three required jobs passed after restoration. The snapshot still showed `UNSTABLE` while an optional Bugbot review was running. The PR was closed without merging.

The [saved GitHub API observations](evidence/pr-14.json) preserve the active rule, both PR states and the closure. Compare `swapped_weights.checks` with `restored_weights.checks` for the required flags and job links. The file is a point-in-time export. The live PR now shows the final closed state.

## Reproduce the finding locally

The two fixture directories match the corresponding PR bundles byte for byte. Run each command separately from the repository root on Linux with Python 3.12 and OpenSSL 3. The first command intentionally exits 1.

```bash
python3.12 -m drift_sentinel check --bundle fixtures/swapped --out out/swapped
python3.12 -m drift_sentinel check --bundle fixtures/clean --out out/clean
```

Compare the two `summary.md` files. Both signatures verify. Five of six payloads match after the swap and all six match after restoration. This exercise covers the integrity of a synthetic release bundle. It does not assess model behavior, the safety of already approved bytes or what a production service loaded.
