#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ ! -x dist/hostrecon-linux-amd64 ]]; then
  ./scripts/build.sh
fi
BIN="${BIN:-dist/hostrecon-linux-amd64}"
TMP_ROOT="$(mktemp -d /tmp/hostrecon-perf.XXXXXX)"
cleanup() {
  python3 - "$TMP_ROOT" <<'PY'
import shutil, sys
shutil.rmtree(sys.argv[1], ignore_errors=True)
PY
}
trap cleanup EXIT

python3 - "$TMP_ROOT" <<'PY'
import os, sys
root=sys.argv[1]
for mode,n in [('standard',20000),('deep',100000)]:
    d=os.path.join(root,mode)
    for i in range(n):
        sub=os.path.join(d,f"d{i//100:04d}")
        if i%100==0:
            os.makedirs(sub,exist_ok=True)
        with open(os.path.join(sub,f"app-{i:06d}.conf"),'w') as f:
            f.write("synthetic\n")
print("fixture root:",root)
PY

run_mode() {
  local mode="$1" dir="$2" budget="$3" timeout="$4"
  python3 scripts/perf_runner.py "$BIN" "$mode" "$dir" "$budget" "$timeout"
}
run_mode standard "$TMP_ROOT/standard" 22000 30s
run_mode deep "$TMP_ROOT/deep" 105000 120s
