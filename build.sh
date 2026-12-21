#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=${1:?pass an empty absolute output directory outside the checkout}
mode=${2:-all}
case "$mode" in all|--profiles-only|--nectere-v2) ;; *) exit 2;; esac
case "$out" in /*) ;; *) exit 2;; esac
python3 - "$PWD" "$out" <<'PY'
import os, sys
repo = os.path.realpath(sys.argv[1])
dest = os.path.realpath(sys.argv[2])
if dest == repo or dest.startswith(repo + os.sep):
    sys.stderr.write('output directory must be outside the checkout\n')
    sys.exit(2)
PY
test -z "$(git status --porcelain)" || { echo 'dirty source tree' >&2; exit 1; }
mkdir -p "$out"
test -z "$(ls -A "$out")" || exit 2
revision=$(git rev-parse HEAD)
if [ "$mode" = --nectere-v2 ]; then
  # Keep the exact five approved packages and the two existing witness roles.
  set -- packages/emergent-knowledge-crystallizer packages/federated-verifier-guild \
    packages/mobile-accord-concierge packages/throughput-pacer-daemon packages/zero-token-gate-witness
else
  set -- packages/*
fi
for source in "$@"; do
  [ -d "$source" ] || { echo "missing package: $source" >&2; exit 1; }
  name=$(basename "$source")
  if [ "$mode" = --profiles-only ] && [ -f "$source/agents/$name/agent.json" ]; then
    continue
  fi
  dir="$out/$name"
  cp -R "$source" "$dir"
  cmd=""
  case "$name" in
    concordia-aggregation-verifier) cmd=nectere-concordia;;
    conspectus-checkpoint-witness) cmd=nectere-conspectus-witness;;
    fabrica-budget-guard) cmd=nectere-fabrica-guard;;
    fides-standing-gate) cmd=nectere-fides-gate;;
    instantia-refutation-witness) cmd=nectere-instantia-witness;;
    memoria-vote-replay) cmd=nectere-memoria-replay;;
    portus-transfer-witness) cmd=nectere-portus-witness;;
    speculum-repro-witness) cmd=nectere-speculum-witness;;
    throughput-pacer-daemon) cmd=nectere-pacer;;
    zero-token-gate-witness) cmd=nectere-gate-witness;;
    *)
      if [ -f "$source/agents/$name/agent.json" ]; then
        echo "unmapped helper package: $name" >&2
        exit 1
      fi
      ;;
  esac
  python3 - "$dir" "$revision" "$cmd" "$mode" <<'PY'
import json, pathlib, sys

directory = pathlib.Path(sys.argv[1])
revision = sys.argv[2]
expected_cmd = sys.argv[3]
v2 = sys.argv[4] == '--nectere-v2'
name = directory.name

for p in sorted(directory.rglob('*')):
    if p.is_symlink() or (not p.is_dir() and not p.is_file()):
        raise SystemExit(f'{name}: unsafe symlink or non-regular entry: {p.relative_to(directory).as_posix()}')

candidates = [
    ('agent', directory / 'agents' / name / 'agent.md'),
    ('zero-token-helper', directory / 'agents' / name / 'agent.json'),
    ('skill', directory / 'skills' / name / 'SKILL.md'),
    ('pipeline-component', directory / 'pipelines' / 'components' / f'{name}.yaml'),
]
matched = [(cap, path) for cap, path in candidates if path.is_file()]
if len(matched) != 1:
    raise SystemExit(f'{name}: expected exactly one primary entrypoint, found {len(matched)}')

primary, entry = matched[0]
entry_rel = entry.relative_to(directory).as_posix()

witnesses = {
    'concordia-aggregation-verifier',
    'conspectus-checkpoint-witness',
    'federated-verifier-guild',
    'fides-standing-gate',
    'instantia-refutation-witness',
    'memoria-vote-replay',
    'portus-transfer-witness',
    'speculum-repro-witness',
    'zero-token-gate-witness',
}
caps = [primary]
if name in witnesses:
    if primary not in ('agent', 'zero-token-helper'):
        raise SystemExit(f'{name}: verifier/witness requires agent or zero-token-helper primary capability')
    caps.append('verifier/witness')

version_v101 = {
    'emergent-knowledge-crystallizer',
    'federated-verifier-guild',
    'mobile-accord-concierge',
}
pkg_version = '1.0.1' if name in version_v101 else '1.0.0'

manifest = dict(
    schema=1,
    name=name,
    version='1.2.0' if v2 else pkg_version,
    revision=revision,
    nectere=dict(min='1.29.0', max_exclusive='3.0.0') if v2 else dict(min='1.8.0', max_exclusive='2.0.0'),
    nexum=dict(min='3.7.0' if v2 else '3.4.0', max_exclusive='4.0.0'),
    capabilities=caps,
    entry=entry_rel,
)

files = [dict(path=entry_rel, sha256='')]
declared = {entry_rel}

if primary == 'zero-token-helper':
    manifest['protocol'] = 1
    command = json.loads(entry.read_text())['command_spec']['command']
    if not expected_cmd or command != f'bin/{expected_cmd}':
        raise SystemExit(f'{name}: command_spec.command {command!r} does not match bin/{expected_cmd}')
    files.extend(
        dict(path=command, target=f'{os_name}/{arch}', sha256='')
        for os_name in ('darwin', 'linux')
        for arch in ('amd64', 'arm64')
    )
elif expected_cmd:
    raise SystemExit(f'{name}: non-helper package unexpectedly mapped to command {expected_cmd!r}')
elif primary == 'skill':
    support_root = directory / 'skills' / name
    for p in sorted(support_root.rglob('*'), key=lambda q: q.relative_to(directory).as_posix()):
        if p.is_file() and p != entry:
            rel = p.relative_to(directory).as_posix()
            files.append(dict(path=rel, sha256=''))
            declared.add(rel)
elif primary == 'pipeline-component':
    support_root = directory / 'pipelines' / 'components' / name
    if support_root.is_dir():
        for p in sorted(support_root.rglob('*'), key=lambda q: q.relative_to(directory).as_posix()):
            if p.is_file():
                rel = p.relative_to(directory).as_posix()
                files.append(dict(path=rel, sha256=''))
                declared.add(rel)

actual_files = sorted(p.relative_to(directory).as_posix() for p in directory.rglob('*') if p.is_file())
unexpected = [rel for rel in actual_files if rel not in declared]
if unexpected:
    raise SystemExit(f'{name}: unexpected undeclared files: {unexpected}')
if len(files) > 128:
    raise SystemExit(f'{name}: too many files ({len(files)} > 128)')

manifest['files'] = files
(directory / 'nectere-extension.json').write_text(json.dumps(manifest, indent=2) + '\n')
PY
  if [ -z "$cmd" ]; then
    continue
  fi
  for os in darwin linux; do
    for arch in amd64 arm64; do
      GOWORK=off CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -mod=readonly -trimpath -buildvcs=true -ldflags="-s -w" -o "$dir/targets/$os/$arch/bin/$cmd" "./cmd/$cmd"
    done
  done
done
test "$revision" = "$(git rev-parse HEAD)" && test -z "$(git status --porcelain)" || {
  echo 'source changed during build' >&2
  exit 1
}
