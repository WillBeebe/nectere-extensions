# Nectere extensions

Curated [Nectere](https://github.com/WillBeebe/nectere) extensions live here. The specialist profiles are emergent-knowledge-crystallizer, mobile-accord-concierge and federated-verifier-guild. The executable helpers are concordia-aggregation-verifier, throughput-pacer-daemon and zero-token-gate-witness.

Run `go test ./...` to exercise the helper engines. From a clean checkout, run `./build.sh /absolute/empty/output` to prepare the unsigned package directories for macOS and Linux on arm64 and amd64. The builder uses the checked-out commit as the source revision. Sign only on the maintainer workstation using `nectere-ext publish --registry /path/to/snapshot --sequence 1 --key /path/to/private-key /absolute/empty/output/*`. Use a higher sequence for each subsequent snapshot. Test the resulting signed packages with `nectere-ext check` and check the entire snapshot with `nectere-ext verify --registry /path/to/snapshot`.

Binaries use the shared Nectere NDJSON v1 runner. The gate witness requires independent assignment and a digest-bound task report. It never receives the host signing key. Approved releases are pinned by Nectere at build time.

The `v1.0.1` snapshot updates the three profiles and carries forward the two signed `1.0.0` helpers. Use `./build.sh /absolute/empty/output --profiles-only` to prepare these profiles. Before signing the new snapshot, add the original helper package directories from the verified `v1.0.0` release, including their manifests and all target binaries.
