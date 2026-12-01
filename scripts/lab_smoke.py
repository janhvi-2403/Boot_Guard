"""Smoke test: run every Attack Lab scenario through the full pipeline and print a summary.

Usage (inside BOSS):  python3 scripts/lab_smoke.py
"""
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.webapp.lab import ATTACKS, AttackLab, NeedsAction  # noqa: E402

lab = AttackLab()
t = time.time()
print("snapshot:", lab.ensure_snapshot())
print("reset:", lab.reset(), f"{time.time() - t:.2f}s")
for aid in [a["id"] for a in ATTACKS] + ["clean"]:
    t = time.time()
    try:
        r = lab.run_attack(aid)
    except NeedsAction as e:
        print(f"{aid:24s} NEEDS_ACTION: {e}")
        continue
    v, tr, rt = r["verdict"], r["trust"], r["realtime"]
    seq = [s["pattern_id"] for s in r["sequence"]]
    fs = [(f["path"].split("/")[-1], f["category"], f["severity"], f["correlation"]["status"]) for f in r["findings"]][:3]
    print(f"{aid:24s} {v['level']:9s} trust={tr['trust_score']:3d} verify={r['verification']['status']:17s} "
          f"rt={rt['mode']}/{len(rt['events'])}ev lat={rt['latency_ms']}ms seq={seq} {fs} {time.time() - t:.1f}s")
print("remediate:", {k: v for k, v in lab.run_attack("kernel_trojan").items() if k == "verdict"}, "->", lab.remediate().get("verdict_after"))
