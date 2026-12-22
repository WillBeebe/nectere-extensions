<p align="center">
  <img src="assets/logo.svg" width="72" height="72" alt="Nectere Extensions" />
</p>

<h1 align="center">Nectere Extensions</h1>

<p align="center">
  <em>ex·ten·si·ō·nēs</em> (Lat. “reach”) — <strong>The instrument case · Does this file exist? You could ask a model. Or you could check.</strong><br />
  <strong>16 signed packages</strong> across four extension capabilities (<code>zero-token-helper</code>, <code>agent</code>, <code>skill</code>, and <code>pipeline-component</code>), spanning 6 baseline packages and 10 Wave 1–4 ecosystem extensions.
</p>

<p align="center">
  <a href="https://catena.fyi/extensions/">Website</a> ·
  <a href="site/agents.md">Agent Brief</a> ·
  <a href="https://nectere.fyi/">Nectere</a> ·
  <a href="https://catena.fyi/">Catena</a> ·
  <a href="https://catena.fyi/engineering.html">Blueprints</a> ·
  <a href="https://comlink.fyi/">Comlink</a> ·
  <a href="https://nexum.fyi/">Nexum</a> ·
  <a href="https://fari.fyi/">Fari</a> ·
  <a href="https://github.com/WillBeebe/catena/blob/main/ROADMAP.md">Roadmap</a>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/stack-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/stack-light.svg" />
    <img src="assets/stack-dark.svg" width="840" alt="Nectere Extensions dark header plate: The instrument case — three gunmetal slots with raised enamel-red helper tool" />
  </picture>
</p>

---

> **Does this file exist? You could ask a language model. Or you could check.**
> Pick the gate witness for a file check. Pick the reproduction witness for a pair of builds. Pick the checkpoint witness for a workspace handoff. These helpers run without spending model tokens. They get scoped authority for the job. The host keeps its signing key.

> [!NOTE]
> **Integration Companion** · Curated packages for [Nectere](https://github.com/WillBeebe/nectere) (`exthelper.RunCLI` NDJSON v1). Standalone static catalog lives in [`site/`](site/). Approved releases are pinned at build time; witness extensions enforce independent assignment and digest-bound task reports (`expected_report_hash`). Has not received an independent third-party audit.

## Extension Catalog

### Executable Zero-Token Helpers (`zero-token-helper`, protocol v1)

All helpers run on the shared Nectere NDJSON v1 runner (`exthelper.RunCLI`) with member-scoped execauth tokens and never receive the host signing key. Cross-compiled by `build.sh` for `darwin/amd64`, `darwin/arm64`, `linux/amd64`, and `linux/arm64`.

| Package | Wave | Capabilities | Binary | Role / Scope |
| :--- | :--- | :--- | :--- | :--- |
| `throughput-pacer-daemon` | Base | `zero-token-helper` | `bin/nectere-pacer` | Deterministic AIMD concurrency and quota pacer across buckets and congestion telemetry |
| `zero-token-gate-witness` | Base | `zero-token-helper`, `verifier/witness` | `bin/nectere-gate-witness` | Command, `file_exists`, `json_valid`, and SHA-256 artifact gate witness signing Ed25519 Nexum WitnessReviews |
| `concordia-aggregation-verifier` | Base | `zero-token-helper`, `verifier/witness` | `bin/nectere-concordia` | Concordia federated aggregation verifier validating `nectere.concordia-input/v1` policies, `agent-report/v1` outputs, and acceptance proofs |
| `memoria-vote-replay` | Wave 1 | `zero-token-helper`, `verifier/witness` | `bin/nectere-memoria-replay` | Zero-`os/exec` Memoria collective vote replay verifier validating content-addressed 27-cell observation pools, adaptive decimal precision policies, and frozen `T=8` posterior handoffs |
| `speculum-repro-witness` | Wave 1 | `zero-token-helper`, `verifier/witness` | `bin/nectere-speculum-witness` | Zero-`os/exec` Speculum/Testis/Tessera build reproduction witness verifying dual Ed25519 attestations, pinned `tessera/pair/v1` fingerprints, canonical `forma.recipe/v1` digests, and workspace-confined local artifacts |
| `conspectus-checkpoint-witness` | Wave 1 | `zero-token-helper`, `verifier/witness` | `bin/nectere-conspectus-witness` | Conspectus workspace checkpoint witness verifying domain-separated Ed25519 `conspectus/checkpoint/v1` pre/post histories, lease generation and `GrantDigest` bindings, and exact changed byte ranges against `owned_paths`/`read_paths` |
| `portus-transfer-witness` | Wave 2 | `zero-token-helper`, `verifier/witness` | `bin/nectere-portus-witness` | Portus v2 transfer witness verifying Ed25519 `portus/grant/v2` `SignedGrant`s, fence/lease bindings, independent `Approval{SHA256,Size}` pins, and read-only `os.OpenRoot`+`O_NOFOLLOW` destination integrity |
| `instantia-refutation-witness` | Wave 2 | `zero-token-helper`, `verifier/witness` | `bin/nectere-instantia-witness` | Instantia counterexample refutation witness implementing wire-compatible stdlib Ed25519 `instantia/claim/v1` verification (without importing `github.com/WillBeebe/instantia`), shortest-input counterexample minimization, and pluggable pinned runners |
| `fides-standing-gate` | Wave 2 | `zero-token-helper`, `verifier/witness` | `bin/nectere-fides-gate` | Fides standing admission/release gate evaluating offline Nexum handoffs, goal plans, appeals, identity bindings, and completeness attestations via `fides.ComputeStanding` against operator-trusted local pin files |
| `fabrica-budget-guard` | Wave 3 | `zero-token-helper` | `bin/nectere-fabrica-guard` | Read-only Fabrica budget and strict-grant auditor (`default_role: operator`, non-witness) inspecting exported scheduler state, `ModelCall` holds, `ModelLimit`/`WorkspaceScope` grants, host controls, fence drift, and workspace mounts |

### Specialist Agent Profiles (`agent`)

| Package | Wave | Capabilities | Entry | Role / Scope |
| :--- | :--- | :--- | :--- | :--- |
| `emergent-knowledge-crystallizer` | Base (`1.0.1`) | `agent` | `agents/emergent-knowledge-crystallizer/agent.md` | Strictly read-only passive epistemic curator distilling board chatter into evidence-pinned blackboard entries |
| `mobile-accord-concierge` | Base (`1.0.1`) | `agent` | `agents/mobile-accord-concierge/agent.md` | Strictly read-only mobile human-approval and escalation concierge producing concise EscalationBridge decision cards |
| `federated-verifier-guild` | Base (`1.0.1`) | `agent`, `verifier/witness` | `agents/federated-verifier-guild/agent.md` | Strictly read-only cross-host and cross-org independent witness and sealed Accord voter |
| `cogitamus-initiative-bridge` | Wave 4 | `agent` | `agents/cogitamus-initiative-bridge/agent.md` | Strictly read-only Cogitamus initiative and `nex_fari` consultation bridge (non-witness) for Wave-2 `probe/v1`/6-slot copy-isolated agendas and Wave-4 pinned local Mac + two-device voice bridge audits |

### Skills (`skill`)

| Package | Wave | Capabilities | Entry | Supporting Files | Role / Scope |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `legatus-audit-publisher` | Wave 4 | `skill` | `skills/legatus-audit-publisher/SKILL.md` | `skills/legatus-audit-publisher/schema/agent-report-v1.json` | Fail-closed validation of `agent-report/v1` bundles (signed `nexum/event/v1` chains + action-expiry digest pins) and offline strict-CSP single-file HTML console publishing via `catena-kit/legatus` |

### Pipeline Components (`pipeline-component`)

| Package | Wave | Capabilities | Entry | Supporting Files | Role / Scope |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vestigium-stale-revalidator` | Wave 3 | `pipeline-component` | `pipelines/components/vestigium-stale-revalidator.yaml` | `pipelines/components/vestigium-stale-revalidator/{README.md,bindings.schema.json,fixtures/sample-graph.json}` | Reusable 3-node sub-DAG for Vestigium stale-claim revalidation (read-only stale-queue sweep -> single-scheduler `dag-ctl recheck` -> read-only post-commit `dispatchPin` verification gate and validated Legatus summary) |

## Testing, Building, and Signing

Run the full race-enabled test suite and static checks:

```sh
gofmt -l .
go vet ./...
go test -race -count=1 ./...
```

From a clean checkout, prepare all 16 unsigned package directories (including all 10 helper binaries cross-compiled for `darwin` and `linux` on `amd64` and `arm64`):

```sh
./build.sh /absolute/empty/output
```

The builder records the checked-out commit as the source revision, enumerates supporting files deterministically for skills and pipeline components, and enforces capability and entrypoint invariants matching `nectere/internal/extension`.

### Prepare the five packages for Nectere 2

Use a clean checkout and a fresh destination for the Nectere 2 signing set.

```sh
./build.sh /absolute/empty/output --nectere-v2
```

This selects the three installed profiles, the throughput pacer and the gate witness. Only the verifier guild and gate witness carry witness authority. Package version `1.2.0` supports Nectere `[1.29.0, 3.0.0)` and Nexum `[3.7.0, 4.0.0)`. The helpers still use NDJSON protocol 1 and the published 1.29.0 helper API. The standalone builder keeps the other eleven packages outside the signing set.

Apply Developer ID signatures to both Darwin variants of both helpers before signing the extension manifests. Changing those files afterward invalidates their recorded digests. Verify the current registry and use a new sequence. Retain every previously served object for older hosts.

To build only the 6 non-binary packages (agent profiles, skills, and pipeline components) without cross-compiling helper binaries:

```sh
./build.sh /absolute/empty/output --profiles-only
```

Before signing a non-binary snapshot that carries forward previously signed helpers, copy the original verified helper package directories (manifests and target binaries) alongside the built non-binary directories.

Sign only on the maintainer workstation using `nectere-ext publish` (increment `--sequence` for each snapshot), then verify the registry snapshot and run conformance checks on every signed package:

```sh
nectere-ext publish --registry /path/to/snapshot --sequence 1 --key /path/to/private-key /absolute/empty/output/*
nectere-ext verify --registry /path/to/snapshot
for pkg in /absolute/empty/output/*; do
  nectere-ext check --json "$pkg"
done
```

Approved releases are pinned by Nectere at build time. All witness extensions require independent assignment and digest-bound task reports (`expected_report_hash`).

---

## Part of the Catena Ecosystem

[00 · Catena](https://catena.fyi/) · [01 · Comlink](https://comlink.fyi/) · [02 · Nexum](https://nexum.fyi/) · [03 · Fari / faric](https://fari.fyi/) · [04 · Nectere](https://nectere.fyi/) · [Engineering](https://catena.fyi/engineering.html) · [Roadmap](https://github.com/WillBeebe/catena/blob/main/ROADMAP.md)
