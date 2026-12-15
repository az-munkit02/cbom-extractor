import importlib.util
import json
import re
import sys
from pathlib import Path

corpus, result_path, root = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
spec = importlib.util.spec_from_file_location("score_recall", root / "scanner/src/score-recall.py")
sr = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sr)
hits = {}
for a in json.loads(result_path.read_text())["assets"]:
    for loc in a["locations"]:
        hits.setdefault(loc, []).append((sr.family_of(a), a["name"], a["found_by"]))
for f in sorted(p for p in corpus.rglob("*") if p.is_file()):
    rel = f.relative_to(corpus).as_posix()
    rows = []
    for n, line in enumerate(f.read_text().splitlines(), 1):
        m = re.search(r"expect ([\w-]+)", line)
        if not m:
            continue
        found = hits.get(f"{rel}:{n}", [])
        same = [h for h in found if h[0] == m.group(1)]
        verdict = "found" if same else "partial" if found else "MISSED"
        rows.append((m.group(1), verdict, sorted({f"{h[1]} ({h[2]})" for h in (same or found)})))
    ok = sum(r[1] == "found" for r in rows)
    print(f"\n{rel}: found {ok}/{len(rows)}")
    for fam, verdict, got in rows:
        if verdict != "found":
            print(f"   {verdict:7} {fam:7} {', '.join(got)}")
