# Try Nectere Extensions locally

Signed helper binaries, specialist agent profiles, and skills for Nectere swarms (`14` signed packages across `zero-token-helper`, `agent`, and `skill`).

- Source: https://github.com/WillBeebe/nectere-extensions
- Website: https://catena.fyi/extensions/
- Host runtime: https://nectere.fyi/
- Collection: https://catena.fyi/

## Test and vet

Requires Go 1.26 or newer.

```sh
git clone https://github.com/WillBeebe/nectere-extensions.git
cd nectere-extensions
gofmt -l .
GOWORK=off go vet -mod=readonly ./...
GOWORK=off go test -mod=readonly -race -count=1 ./...
GOWORK=off go -C concordia vet -mod=readonly ./...
GOWORK=off go -C concordia test -mod=readonly -race -count=1 ./...
```

## Build all 14 unsigned package directories

Cross-compiles all 9 helper binaries (`exthelper.RunCLI` NDJSON v1, including `nectere-concordia` from isolated `concordia/go.mod`) for `darwin/amd64`, `darwin/arm64`, `linux/amd64`, and `linux/arm64`, and packages all 5 non-binary profiles:

```sh
./build.sh /absolute/empty/output
```

Build only the 5 non-binary packages (4 agent profiles and 1 skill):

```sh
./build.sh /absolute/empty/output --profiles-only
```

Build the 8 Nectere v2 signing-set packages (`5` baseline + `speculum-repro-witness`, `portus-transfer-witness`, `fides-standing-gate`):

```sh
./build.sh /absolute/empty/output --nectere-v2
```

## Publish and verify signed registry snapshots

Sign only on the maintainer workstation (increment `--sequence` for each snapshot):

```sh
nectere-ext publish --registry /path/to/snapshot --sequence 1 --key /path/to/private-key /absolute/empty/output/*
nectere-ext verify --registry /path/to/snapshot
for pkg in /absolute/empty/output/*; do
  nectere-ext check --json "$pkg"
done
```

## Trust boundaries

All helpers receive member-scoped `execauth` tokens and never receive the host signing key. Witness extensions enforce independent assignment and digest-bound task reports (`expected_report_hash`). Approved releases are pinned by Nectere at build time. Has not received an independent third-party audit.
