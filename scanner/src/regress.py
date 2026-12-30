"""Scan each target/<name>/src (or each folder in --repos) into a new folder, in the cbom-extractor:dev image with cbom-scan.py and the rules of this working tree.
With --base, list per target the findings (file:line, family) that were lost or gained, and the lines whose assets changed
(name, family, primitive, status, advisory, dependency), write diff.json, and exit 1 if any finding was lost."""
import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TARGETS = ROOT / "target"
IMAGE = "cbom-extractor:dev"
FIELDS = ("name", "family", "primitive", "status", "advisory", "dependency")
DOCKER = ["docker", "run", "--rm", "--platform", "linux/amd64"]

def findings(result):
    by_family, by_line = {}, {}
    for a in json.loads(result.read_text())["assets"]:
        for loc in a["locations"]:
            by_family.setdefault((loc, a["family"] or ""), set()).add(a["name"])
            by_line.setdefault(loc, set()).add(tuple(a.get(k) for k in FIELDS))
    return by_family, by_line

def diff(base, new):
    report = {}
    for result in sorted(new.glob("*/cbom-result.json")):
        t, old = result.parent.name, base / result.parent.name / "cbom-result.json"
        if not old.exists():
            report[t] = "no base"
            continue
        (fo, lo), (fn, ln) = findings(old), findings(result)
        show = lambda d, keys: [f"{l} {f} {sorted(d[l, f])}" for l, f in sorted(keys)]
        changed = [{"location": loc, "base": sorted(lo[loc], key=str), "new": sorted(ln[loc], key=str)}
                   for loc in sorted(lo.keys() & ln.keys()) if lo[loc] != ln[loc]]
        report[t] = {"base": len(fo), "new": len(fn), "lost": show(fo, fo.keys() - fn.keys()), "added": show(fn, fn.keys() - fo.keys()),
                     "changed": changed}
    (new / "diff.json").write_text(json.dumps(report, indent=1))
    return report

def check_image():
    want = re.search(r"ARG OPENGREP_VERSION=v(\S+)", (ROOT / "scanner/Dockerfile").read_text()).group(1)
    got = subprocess.run([*DOCKER, "--entrypoint", "opengrep", IMAGE, "--version"], capture_output=True, text=True)
    if got.returncode or got.stdout.strip() != want:
        sys.exit(f"{IMAGE} runs opengrep {got.stdout.strip() or got.stderr.strip()[:200]}, scanner/Dockerfile pins {want}. "
                 f"Fix: docker build --platform linux/amd64 -t {IMAGE} scanner")

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path, help="new output folder")
    ap.add_argument("--base", type=Path, help="earlier output folder to compare with")
    ap.add_argument("--only", nargs="+", help="target names (default: every target/<name>/src)")
    ap.add_argument("--repos", type=Path, help="scan each folder in this folder, not target/<name>/src")
    args = ap.parse_args()
    if args.out.exists() and any(args.out.iterdir()):
        sys.exit(f"{args.out} is not empty. Fix: give a new folder, so an earlier run stays for comparison")
    pinned = re.findall(r"^fetch (\S+)", (TARGETS / "fetch-targets.sh").read_text(), re.M)
    missing = [t for t in pinned if not (TARGETS / t / "src").is_dir()]
    if missing and not args.only and not args.repos:
        sys.exit(f"targets not fetched: {missing}. Fix: run target/fetch-targets.sh")
    check_image()
    repos = {p.name: p.resolve() for p in sorted(args.repos.iterdir()) if p.is_dir()} if args.repos else \
        {p.parent.name: p for p in sorted(TARGETS.glob("*/src"))}
    if unknown := set(args.only or ()) - set(repos):
        sys.exit(f"--only names not found: {sorted(unknown)}. Fix: use folder names from {args.repos or TARGETS}")
    for t, src in repos.items():
        if args.only and t not in args.only:
            continue
        out = (args.out / t).resolve()
        out.mkdir(parents=True)
        with open(out / "run.log", "w") as log:
            code = subprocess.run([*DOCKER, "--network", "none", "-v", f"{ROOT / 'scanner'}:/scanner:ro", "-v", f"{src}:/src:ro",
                                   "-v", f"{out}:/out", "-e", "CBOM_RULES=/scanner/rules/crypto-asset", "--entrypoint", "python3", IMAGE,
                                   "-I", "-B", "/scanner/src/cbom-scan.py"], stdout=log, stderr=subprocess.STDOUT).returncode
        legs = json.loads((out / "cbom-result.json").read_text())["legs"] if code == 0 else {}
        print(f"{t:<24} exit={code} {legs}", flush=True)
    if args.base:
        report = diff(args.base, args.out)
        for t, r in report.items():
            print(f"{t:<24} " + (r if isinstance(r, str) else
                                 f"{r['base']:>4} -> {r['new']:>4}  lost {len(r['lost'])}  added {len(r['added'])}  changed {len(r['changed'])}"))
        sys.exit(1 if any(isinstance(r, dict) and r["lost"] for r in report.values()) else 0)
