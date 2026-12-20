# `vestigium-stale-revalidator`

Reusable 3-node Nectere pipeline component (`pipeline-component`) that connects a
[Vestigium](https://github.com/WillBeebe/vestigium) evidence-backed claim DAG
(`vestigium/v1`) to operator-approved Nectere recheck pipelines. One
`dag-ctl recheck` pass is the single point of effect: it dispatches, verifies,
and commits each refresh under its `dispatchPin` check. A read-only gate then
audits the commits and publishes a [Legatus](https://github.com/WillBeebe/catena-kit/tree/main/legatus)
`agent-report/v1` summary.

## Sub-DAG Architecture

```text
stale_queue_sweep (read-only, no sidecar calls, no graph writes)
  │  validates graph + bindings.schema.json, computes deterministic queue
  │  (depth asc, expiry asc, claim_id asc), captures baseline pins for audit
  ▼
bound_upstream_reexecute (the only stage with side effects)
  │  runs `dag-ctl recheck` exactly once (--plan, or --timeout in run mode).
  │  That one process holds <graph>.recheck.lock for the whole pass and, per
  │  claim upstream-first: captures a dispatchPin, runs the bound pipeline,
  │  verifies the finalized Nexum handoff, commits under a short
  │  vestigium.Update transaction only if the pin still holds, then reloads
  │  the graph so refreshed upstream claims unblock dependents in the same pass
  ▼
dispatch_pin_commit_gate (read-only verification + publication)
     never re-invokes recheck or writes the graph; audits every item against
     post-run `vestigium list/stale/provenance` and the baseline pins, fails
     closed on mismatches or unresolved work, and writes + validates one
     agent-report/v1 summary
```

An interrupted or timed-out recheck pass does not cancel submitted pipelines.
The component records their run IDs (`dag-ctl runs`, `dag-ctl status`) instead
of re-invoking recheck. Claims that were committed are no longer stale, so a
later pass never dispatches them again.

## Package Layout

- `pipelines/components/vestigium-stale-revalidator.yaml` — Signed entrypoint sub-DAG (`extdata.ValidatePipeline` / `schema.LoadFile` compliant)
- `pipelines/components/vestigium-stale-revalidator/bindings.schema.json` — JSON Schema (Draft 2020-12) for operator-owned `bindings.json`
- `pipelines/components/vestigium-stale-revalidator/fixtures/sample-graph.json` — Valid `vestigium/v1` fixture demonstrating transitive invalidation (`src-api-spec` rev 2 -> stale `svc-auth-policy` -> stale `deploy-readiness`, while `ops-budget-cap` stays fresh)
- `pipelines/components/vestigium-stale-revalidator/README.md` — This operator guide

## Composing in a Parent Pipeline

Include the component with `uses:` and pass operator-controlled inputs via `with:`:

```yaml
version: 1
name: memory-revalidation-pipeline
nodes:
  - id: recheck_memory
    name: Recheck Stale Vestigium Claims
    uses: ./components/vestigium-stale-revalidator.yaml
    with:
      graph_path: ./memory.json
      bindings_path: ./bindings.json
      recheck_mode: run
      pipeline_timeout: 30m
      legatus_report_path: ./reports/recheck.json
```

For offline preview without sidecar calls or graph mutation, set `recheck_mode: plan`.
The component runs the equivalent one-shot commands below. It never uses
`--watch`, which runs until interrupted; use that form only from a terminal:

```sh
dag-ctl recheck --graph memory.json --bindings bindings.json --plan
dag-ctl recheck --graph memory.json --bindings bindings.json --timeout 30m > recheck.json
```

## Operator `bindings.json` Security Contract

Validate `bindings.json` against [bindings.schema.json](bindings.schema.json):

```json
{
  "bindings": {
    "svc-auth-policy": {
      "pipeline_path": "check-auth-policy.yaml",
      "node": "verify_rbac",
      "ttl": "24h"
    },
    "deploy-readiness": {
      "pipeline_id": "release-gate-check",
      "node": "decision",
      "inputs": { "channel": "candidate" },
      "ttl": "6h"
    }
  }
}
```

Security and fail-closed invariants:
- **Operator authority only:** The claim graph never supplies commands, prompts, or workspace paths. Unbound claims are left stale (`status: "unbound"`) and block downstream dependents.
- **Exclusive target & positive TTL:** Every binding requires a valid `node`, a strictly positive Go duration `ttl`, and **exactly one** of `pipeline_id` or `pipeline_path` (relative paths resolve beside `bindings.json`). Unknown or duplicate keys and unknown claim IDs are rejected.
- **Lock separation:** One scheduler holds `<graph>.recheck.lock` (`O_NOFOLLOW` + non-blocking `flock`) while pipelines execute, leaving Vestigium's short writer lock free for ordinary concurrent revisions.
- **Finalized handoff verification:** Neither a completed run nor a self-reported digest is accepted. The selected node must be `completed` + `accepted` with a finalized Nexum `TaskHandoffV3` whose `NodeID`, `Slot` (`"output"`), `Outcome`, `Digest`, `TaskID`, `ProtocolID`, `Head`, and exact output bytes verify offline.
- **`dispatchPin` commit check (inside `dag-ctl recheck`):** Under `vestigium.Update`, the recheck process checks that the target claim and all upstream ancestors match their dispatch-time 10-field `claimPin`, no ancestor expired or became stale, and the target is still stale. Any drift marks the item `superseded` without modifying the graph; its run output is discarded.
- **Post-commit gate:** The third node only reads. It reports `error` if a `refreshed` claim's persisted evidence, revision, expiry or dependency snapshots disagree with its item, or if the recheck report is missing, and `attention` for any `failed`, `superseded`, `blocked` or `unbound` item.

## Item Statuses & Sample Fixture

Every report item carries `claim_id` and `status` in `{planned, refreshed, failed, blocked, unbound, superseded}` plus applicable `run_id`, `digest`, `task_id`, `result_hash`, `blocked_by`, and `reason`.

In [fixtures/sample-graph.json](fixtures/sample-graph.json) (evaluated at `2026-12-13T12:30:00Z`):
1. `src-api-spec` (depth 0, rev 2) is fresh after an mTLS spec revision.
2. `svc-auth-policy` (depth 1, rev 1) is stale (`upstream_revised`) — scheduled priority 1.
3. `deploy-readiness` (depth 2, rev 1) is stale (`upstream_stale` via `svc-auth-policy`) — scheduled priority 2. In run mode it is dispatched in the same pass once `svc-auth-policy` is committed and the graph is reloaded; if `svc-auth-policy` fails, it is reported `blocked`.
4. `ops-budget-cap` (depth 0, rev 1) is unrelated and remains fresh (omitted from queue).
