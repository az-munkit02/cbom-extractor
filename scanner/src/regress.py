"""Scan each target/<name>/src with cbom-scan.py into a new folder. With --base, list the findings (file:line, family) that each target lost or gained against an earlier run, write diff.json, and exit 1 if any were lost."""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = ROOT / "target"

def findings(result):
    out = {}
    for a in json.loads(result.read_text())["assets"]:
        for loc in a["locations"]:
            out.setdefault((loc, a["family"] or ""), set()).add(a["name"])
    return out

def diff(base, new):
    report = {}
    for result in sorted(new.glob("*/cbom-result.json")):
        t, old = result.parent.name, base / result.parent.name / "cbom-result.json"
        if not old.exists():
            report[t] = "no base"
            continue
        o, n = findings(old), findings(result)
        show = lambda d, keys: [f"{l} {f} {sorted(d[l, f])}" for l, f in sorted(keys)]
        report[t] = {"base": len(o), "new": len(n), "lost": show(o, o.keys() - n.keys()), "added": show(n, n.keys() - o.keys())}
    (new / "diff.json").write_text(json.dumps(report, indent=1))
    return report

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path, help="new output folder")
    ap.add_argument("--base", type=Path, help="earlier output folder to compare with")
    ap.add_argument("--only", nargs="+", help="target names (default: every target/<name>/src)")
    args = ap.parse_args()
    if args.out.exists() and any(args.out.iterdir()):
        sys.exit(f"{args.out} is not empty. Fix: give a new folder, so an earlier run stays for comparison")
    pinned = re.findall(r"^fetch (\S+)", (TARGETS / "fetch-targets.sh").read_text(), re.M)
    missing = [t for t in pinned if not (TARGETS / t / "src").is_dir()]
    if missing and not args.only:
        sys.exit(f"targets not fetched: {missing}. Fix: run target/fetch-targets.sh")
    env = os.environ | {"CBOM_RULES": str(ROOT / "scanner/rules/crypto-asset")}
    for t in args.only or sorted(p.parent.name for p in TARGETS.glob("*/src")):
        out = args.out / t
        out.mkdir(parents=True)
        with open(out / "run.log", "w") as log:
            code = subprocess.run([sys.executable, Path(__file__).with_name("cbom-scan.py"), "--repo", TARGETS / t / "src", "-o", out],
                                  env=env, stdout=log, stderr=subprocess.STDOUT).returncode
        legs = json.loads((out / "cbom-result.json").read_text())["legs"] if code == 0 else {}
        print(f"{t:<24} exit={code} {legs}", flush=True)
    if args.base:
        report = diff(args.base, args.out)
        for t, r in report.items():
            print(f"{t:<24} " + (r if isinstance(r, str) else f"{r['base']:>4} -> {r['new']:>4}  lost {len(r['lost'])}  added {len(r['added'])}"))
        sys.exit(1 if any(isinstance(r, dict) and r["lost"] for r in report.values()) else 0)
