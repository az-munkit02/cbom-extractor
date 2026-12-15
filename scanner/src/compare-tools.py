"""Score every CBOM tool on the same targets with the same rules. Writes output/tool-compare.json.

Ours: output/<target>/cbom-result.json. Others: output/tools/<tool>/<target>/cbom-result.json (from flatten-cbom.py).
Unit: corpus = expect marker (family, file:line); juice-shop/webgoat/dvwa = ground-truth row (family, file);
authentik = grep candidate line (any family at file:line, not labeled truth).
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

root = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("score_recall", root / "scanner/src/score-recall.py")
sr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sr)
TOOLS = ["ours", "cdxgen", "cbomkit", "theia", "cbom-lens"]
TRUTH_TARGETS = ["juice-shop", "webgoat", "dvwa"]

def load(tool, target):
    p = root / ("output" if tool == "ours" else f"output/tools/{tool}") / target / "cbom-result.json"
    return json.loads(p.read_text())["assets"] if p.exists() else None

def corpus_hits(assets):
    found = {(sr.family_of(a), loc) for a in assets for loc in a["locations"]}
    src = root / "target/corpus/src"
    expected = [(m.group(1), f"{f.relative_to(src).as_posix()}:{n}")
                for f in sorted(p for p in src.rglob("*") if p.is_file())
                for n, line in enumerate(f.read_text(errors="ignore").splitlines(), 1) if (m := re.search(r"expect (\w+)", line))]
    return expected, {e for e in expected if e in found}

def truth_hits(target, assets):
    truth = json.loads((root / "target" / target / "ground-truth.json").read_text())
    rows = sr.score(truth, {"assets": assets})["rows"]
    return [(r["family"], r["file"]) for r in rows], {(r["family"], r["file"]) for r in rows if r["verdict"] == "found"}

def candidate_hits(target, assets):
    p = root / "output" / target / "candidates.json"
    cand = json.loads(p.read_text()) if p.exists() else json.loads((root / "output/authentik/candidate-check.json").read_text())["lines"]
    locs = {loc for a in assets for loc in a["locations"]}
    expected = [(c["ext"], c["loc"]) for c in cand]
    return expected, {e for e in expected if e[1] in locs}

def compare(target, hits_fn):
    per_tool, expected = {}, None
    lang_of = (lambda e: e[1].split("/")[0]) if target == "corpus" else (lambda e: e[0])
    for tool in TOOLS:
        assets = load(tool, target)
        if assets is None:
            continue
        expected, hit = hits_fn(assets)
        expected = sorted(set(expected))
        per_tool[tool] = {"assets": len(assets), "hit": hit}
    ours = per_tool.get("ours", {}).get("hit", set())
    union = set().union(*(v["hit"] for v in per_tool.values()))
    return {
        "target": target, "expected": len(expected),
        "tools": {t: {"assets": v["assets"], "found": len(v["hit"]), "adds_over_ours": len(v["hit"] - ours),
                      "adds_examples": sorted(map(list, v["hit"] - ours))[:8]} for t, v in per_tool.items()},
        "union_all": len(union), "missed_by_all": sorted(map(list, set(expected) - union))[:40],
        "by_language": {lang: {t: sum(lang_of(e) == lang for e in v["hit"]) for t, v in per_tool.items()}
                        | {"expected": sum(lang_of(e) == lang for e in expected)}
                        for lang in sorted({lang_of(e) for e in expected})}}

if __name__ == "__main__":
    if sys.argv[1:]:
        results = [compare(t, lambda a, t=t: candidate_hits(t, a)) for t in sys.argv[1].split(",")]
        out = root / "output/tool-compare-random.json"
    else:
        results = [compare("corpus", corpus_hits)]
        results += [compare(t, lambda a, t=t: truth_hits(t, a)) for t in TRUTH_TARGETS]
        results.append(compare("authentik", lambda a: candidate_hits("authentik", a)))
        out = root / "output/tool-compare.json"
    out.write_text(json.dumps(results, indent=1))
    for r in results:
        cells = "  ".join(f"{t}={v['found']}(+{v['adds_over_ours']})" for t, v in r["tools"].items())
        print(f"{r['target']:11} /{r['expected']:<4} {cells}  union={r['union_all']}")
