#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=${1:?pass an empty absolute output directory outside the checkout}
mode=${2:-all}
case "$mode" in all|--profiles-only) ;; *) exit 2;; esac
case "$out" in /*) ;; *) exit 2;; esac
test -z "$(git status --porcelain)" || { echo 'dirty source tree' >&2; exit 1; }
mkdir -p "$out"
test -z "$(ls -A "$out")" || exit 2
revision=$(git rev-parse HEAD)
for source in packages/*; do
  name=$(basename "$source")
  if [ "$mode" = --profiles-only ]; then
    case "$name" in
      concordia-aggregation-verifier|throughput-pacer-daemon|zero-token-gate-witness) continue;;
    esac
  fi
  dir="$out/$name"
  cp -R "$source" "$dir"
  python3 - "$dir" "$revision" <<'PY'
import json,pathlib,sys
directory=pathlib.Path(sys.argv[1])
name=directory.name
entry=next((directory/'agents'/name).glob('agent.*'))
helper=entry.suffix=='.json'
caps=['zero-token-helper' if helper else 'agent']
if name in ('concordia-aggregation-verifier','federated-verifier-guild','zero-token-gate-witness'):
    caps.append('verifier/witness')
manifest=dict(schema=1,name=name,version="1.0.0" if helper else "1.0.1",revision=sys.argv[2],
    nectere=dict(min='1.8.0',max_exclusive='2.0.0'),nexum=dict(min='3.4.0',max_exclusive='4.0.0'),
    capabilities=caps,entry=entry.relative_to(directory).as_posix())
files=[dict(path=manifest['entry'],sha256='')]
if helper:
    manifest['protocol']=1
    command=json.loads(entry.read_text())['command_spec']['command']
    files.extend(dict(path=command,target=os+'/'+arch,sha256='') for os in ('darwin','linux') for arch in ('amd64','arm64'))
manifest['files']=files
(directory/'nectere-extension.json').write_text(json.dumps(manifest,indent=2)+'\n')
PY
  case "$name" in
    concordia-aggregation-verifier) cmd=nectere-concordia;;
    throughput-pacer-daemon) cmd=nectere-pacer;;
    zero-token-gate-witness) cmd=nectere-gate-witness;;
    *) continue;;
  esac
  for os in darwin linux; do
    for arch in amd64 arm64; do
      CGO_ENABLED=0 GOOS=$os GOARCH=$arch go build -trimpath -buildvcs=true -ldflags="-s -w" -o "$dir/targets/$os/$arch/bin/$cmd" "./cmd/$cmd"
    done
  done
done
