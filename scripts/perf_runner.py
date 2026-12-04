#!/usr/bin/env python3
"""One mode, three isolated samples with VmHWM peak-RSS accounting."""
import json
import os
import statistics
import subprocess
import sys
import time

bin_path, mode, scan_dir, budget, timeout = sys.argv[1:]
args = [
    bin_path, "--mode", mode, "--format", "json", "--scan-dir", scan_dir,
    "--max-files", budget, "--timeout", timeout,
]
times = []
rss = []
codes = []
complete = []
limits = []
for i in range(1, 4):
    out = f"/tmp/hostrecon-perf-{mode}-{i}.json"
    err = f"/tmp/hostrecon-perf-{mode}-{i}.err"
    start = time.monotonic()
    with open(out, "wb") as fo, open(err, "wb") as fe:
        proc = subprocess.Popen(args, stdout=fo, stderr=fe)
    peak_kib = 0
    while proc.poll() is None:
        try:
            with open(f"/proc/{proc.pid}/status", encoding="ascii") as f:
                for line in f:
                    if line.startswith("VmHWM:"):
                        peak_kib = max(peak_kib, int(line.split()[1]))
                        break
        except OSError:
            pass
        time.sleep(0.005)
    code = proc.wait()
    elapsed = time.monotonic() - start
    times.append(elapsed)
    rss.append(peak_kib)
    codes.append(code)
    try:
        with open(out, encoding="utf-8") as f:
            d = json.load(f)
        complete.append(d["complete"])
        limits.append(d["coverage"]["limits_hit"])
        print(
            f"{mode} run={i} exit={code} complete={d['complete']} "
            f"software={len(d['software'])} "
            f"unassociated={len(d['unassociated_configs'])} "
            f"limits={d['coverage']['limits_hit']}"
        )
    except Exception as exc:  # noqa: BLE001 - report malformed output
        print(f"{mode} run={i} exit={code} JSON_ERROR={exc}")
    for path in (out, err):
        try:
            os.unlink(path)
        except OSError:
            pass

print(
    f"{mode} elapsed_seconds={[round(x, 3) for x in times]} "
    f"median={statistics.median(times):.3f} max={max(times):.3f}"
)
print(
    f"{mode} maxrss_kib={rss} peak_kib={max(rss)} "
    f"exit_codes={codes} complete={complete} limits={limits}"
)
