---
name: legatus-audit-publisher
description: >-
  Validate ecosystem agent-report/v1 audit bundles (including signed
  nexum/event/v1 event chains and action-expiry digest pins) and publish
  offline, strict-CSP single-file HTML operator dashboards using
  Nectere's built-in `dag-ctl export` (`--validate` / `--html`) with
  fail-closed release-gate rules.
---

# Legatus Audit Publisher (`legatus-audit-publisher`)

Use this skill to validate `agent-report/v1` deliverables emitted across the
Catena / Nectere ecosystem and render a standalone, offline, hash-pinned CSP
HTML operator console with **fail-closed** gating via
[`nectere/cmd/dag-ctl`](https://github.com/WillBeebe/nectere) (`dag-ctl export`,
backed by Nectere's pure-stdlib `internal/htmlexport` package).

The canonical wire schema lives alongside this skill in
[schema/agent-report-v1.json](schema/agent-report-v1.json).

## 1. Locate or Build `dag-ctl`

Use an installed `dag-ctl` binary or build from a trusted local checkout of
`nectere` with `GOWORK=off`:

```sh
DAG_CTL="${DAG_CTL:-$(command -v dag-ctl || true)}"
if [ -z "$DAG_CTL" ]; then
  # Build from operator-approved nectere checkout into a private temp bin dir
  GOWORK=off go -C "$NECTERE_ROOT" build -trimpath -o "$WORK_BIN/dag-ctl" ./cmd/dag-ctl
  DAG_CTL="$WORK_BIN/dag-ctl"
fi
```

Verify the exporter offline before ingesting production audit artifacts:

```sh
"$DAG_CTL" export --demo
```

## 2. Fail-Closed Operator Publishing Workflow

Always execute **validation before rendering**. Note the exact CLI contract in
`nectere/cmd/dag-ctl/export.go`:
- `dag-ctl export --validate` rejects any schema/file error (`Counts.Invalid > 0`)
  by default and enforces `-no-duplicates` and `-strict-events` (signed
  `nexum/event/v1` chains + action-expiry / digest-pin checks).
- `dag-ctl export --html -strict` aborts before writing HTML when
  `Counts.Invalid > 0`, but does **not** carry a `-strict-events` flag of its
  own. Therefore, release gates MUST run
  `dag-ctl export --validate -no-duplicates -strict-events` FIRST and invoke
  `dag-ctl export --html -strict` ONLY when validation exits `0`.

### Step A — Stage Regular Input Reports Safely

1. Place each single-document `agent-report/v1` JSON report in a dedicated
   reports directory (`$REPORTS_DIR`, e.g. one file per tool/task report).
2. Confirm every input is a regular file (zero symlinks, FIFOs, sockets, or
   devices; zero JSON arrays or NDJSON streams — split watch-mode NDJSON lines
   into individual `.json` files first).
3. Choose output targets (`$OUT_HTML` and optional `$SELF_REPORT`) in a
   **separate existing directory** that does not alias `$REPORTS_DIR`, any
   input file, or each other.

### Step B — Run Strict Validation & Event-Chain Gate

Pin an explicit UTC evaluation timestamp (`-at <RFC3339>`) so action-expiry
checks are deterministic and reproducible across reruns:

```sh
EVAL_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

"$DAG_CTL" export --validate \
  -dir "$REPORTS_DIR" \
  -no-duplicates \
  -strict-events \
  -at "$EVAL_AT" \
  -format json
```

For human triage when exit code is non-zero (`1` = validation/policy failure,
`2` = CLI flag/usage error), re-run with `-format text` to print each
`INVALID`, `DUPLICATE`, `EVENT_CHAIN`, and `ACTION_EXPIRY` diagnostic line.

What `export --validate -no-duplicates -strict-events` enforces:
- **Envelope schema (`agent-report/v1`):** exact `schema == "agent-report/v1"`,
  non-empty `project` and `summary`, `status` in `{"ok", "attention", "error"}`,
  and JSON object `result`.
- **Strict JSON & file guards:** `os.OpenRoot` confinement + `Lstat` +
  `O_NOFOLLOW`/`O_NONBLOCK` + `fstat` regular-file check, valid UTF-8, no
  unpaired UTF-16 surrogate escapes, no duplicate keys at any depth (including
  case-variant top-level envelope keys), no trailing tokens, max size `10 MiB`
  (`DefaultMaxInputBytes`), max nesting depth `32` (`DefaultMaxJSONDepth`).
- **Signed `nexum/event/v1` chains (`result.event_chain` or `nexum/event/v1`-typed `result.events`):**
  pure-stdlib Ed25519 signature verification over `nexum/codifiable-event/v1`,
  non-zero non-low-order X25519 identity validation, sequential `seq` starting
  at `>= 1`, `prev_digest == "genesis"` on chain start and SHA-256 hash links
  thereafter, duplicate envelope digest rejection, optional `pin_author_id` and
  `expected_head` enforcement, max `1024` envelopes per chain and `16384` bytes
  per envelope.
- **Action-expiry & approval digest pins:** evaluates `result.action_expiry`,
  `result.action_expiries`, `result.actions`, top-level `result` expiry/pin
  fields, and event `attrs`/`metrics` (`expires_at`, `action_expires_at`,
  `expires_at_unix_ms`, `ttl_ms`, `expires_at_height`, `current_height`,
  `inspected_digest`, `approved_digest`/`current_digest`) against `-at`. Fails
  on any `expired` (`now >= expires_at` or `current_height >= expires_at_height`),
  `changed` (`inspected_digest != approved_digest`), or `invalid` item (up to
  `256` items per report).

### Step C — Render Strict-CSP Offline HTML Dashboard

Only after Step B exits `0`, render the single-file offline HTML dashboard:

```sh
"$DAG_CTL" export --html \
  -strict \
  -dir "$REPORTS_DIR" \
  -out "$OUT_HTML" \
  -title "Ecosystem Audit Snapshot" \
  -dedupe keep \
  -at "$EVAL_AT" \
  -self-report "$SELF_REPORT"
```

(When bundling Speculum reproduction artifacts alongside reports, add
`-speculum-dir "$SPECULUM_DIR"` or `-speculum "$FILE"`, or use
`dag-ctl export --repro` for Speculum-only reproduction views.)

Security guarantees enforced by `dag-ctl export --html`:
- **Strict hash-pinned CSP:** emits
  `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-...'; script-src 'sha256-...'; base-uri 'none'; form-action 'none'">`
  with exact SHA-256 hashes computed over the static `<style>` and `<script>`
  blocks (verified to contain zero `{{` / `}}` template expressions).
- **Contextual `html/template` escaping & offline isolation:** zero
  `template.HTML`/`JS`/`CSS`/`URL`, zero external network requests or CDN
  assets, zero `innerHTML`/`outerHTML`/`eval`/`document.write`. All cards,
  provenance hashes, and `<details>` evidence panels remain readable even with
  JavaScript disabled.
- **Atomic `0600` output & alias protection:** refuses symlinks, directories,
  non-regular output targets, and any path alias between `-out`, `-self-report`,
  `-dir`, and collected inputs before writing via temp-file + atomic rename.

### Step D — Post-Render Verification & Evidence Recording

```sh
"$DAG_CTL" export --validate -at "$EVAL_AT" "$SELF_REPORT"
shasum -a 256 "$OUT_HTML" "$SELF_REPORT"
```

Record the output HTML SHA-256, self-report SHA-256, `fleet_status`
(`ok` | `attention` | `error` | `empty`), and per-input `raw_sha256` /
`canonical_sha256` provenance in the operator handoff or `nex_work_report`.

## 3. Fail-Closed Rules (Mandatory)

1. **Abort on any validation failure:** Never run `dag-ctl export --html` (or
   promote an existing HTML file) if
   `dag-ctl export --validate -no-duplicates -strict-events` exits non-zero.
2. **Always pass `-strict` to `--html`:** Never publish partial HTML with
   silently isolated malformed inputs on a release or audit gate.
3. **Always pin `-at <RFC3339>`:** Never rely on ambient wall-clock drift when
   certifying action-expiry windows for audit archives.
4. **Never treat the HTML exporter as an authorization authority:** `dag-ctl export`
   is a strictly read-only offline auditor. A green dashboard never approves a
   permission prompt, settles an Accord, or substitutes for full Nexum
   `VerifyTaskHandoffV3` and independent witness quorum checks.
5. **Never relax CSP or splice HTML manually:** Never strip or edit the
   generated `<meta http-equiv="Content-Security-Policy">` tag, add external
   scripts/fonts/stylesheets, or concatenate untrusted report files by shell.
6. **Never overwrite inputs or follow symlinks:** Keep `-out` and
   `-self-report` outside `-dir`, reject symlinked targets, and never pass
   `-allow-empty` on release gates where at least one report is mandatory.

## 4. Diagnostic `InvalidCode` Reference

When `export --validate` or `export --html -strict` fails, triage using the exact diagnostic codes:

| Code | Cause | Remediation |
| :--- | :--- | :--- |
| `read_error` / `unsafe_file` | Missing file, symlink, FIFO, socket, or device | Replace with a regular local file inside `-dir` |
| `too_large` / `max_depth_exceeded` | Input `> 10 MiB` or JSON nesting `> 32` | Bound producer evidence or split oversized blobs |
| `invalid_utf8` | Invalid UTF-8 bytes or unpaired UTF-16 surrogate | Fix producer UTF-8 serialization |
| `duplicate_key` / `trailing_data` | Repeated JSON key (or case-variant top key) / NDJSON | Emit one canonical JSON object per file |
| `empty_input` / `invalid_json` / `invalid_type` | Empty file, malformed JSON, array, or wrong field type | Regenerate valid `agent-report/v1` object |
| `invalid_schema` / `invalid_status` / `missing_field` / `invalid_result` | Wrong `schema`, bad `status`, blank `project`/`summary`, or non-object `result` | Validate against `schema/agent-report-v1.json` |
