"""Which cipherscope algorithm entries the rule tests cover. An entry is covered in a language when one of its
symbol regexes matches the code of a rule-test line of that language, and the expected message of that line has the
same family (or, with no family, the same name). Prints covered/total per language; -o writes the full list."""
import argparse
import importlib.util
import json
import os
import re
import tomllib
from pathlib import Path

RULES = Path(__file__).resolve().parents[1] / "rules"
os.environ.setdefault("CBOM_RULES", str(RULES / "crypto-asset"))
spec = importlib.util.spec_from_file_location("cs", Path(__file__).with_name("cbom-scan.py"))
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)

EXTS = {"C": {".c", ".h"}, "C++": {".cpp", ".cc", ".cxx", ".hpp", ".h"}, "Python": {".py"}, "Swift": {".swift"},
        "Java": {".java"}, "PHP": {".php"}, "Go": {".go"}, "ObjC": {".m", ".mm"}, "JavaScript": {".js", ".mjs", ".cjs"},
        "TypeScript": {".ts", ".tsx"}, "Rust": {".rs"}, "Erlang": {".erl", ".hrl"}, "Kotlin": {".kt", ".kts"}}
OPENGREP = {"c": "C", "cpp": "C++", "python": "Python", "swift": "Swift", "java": "Java", "php": "PHP", "go": "Go",
            "javascript": "JavaScript", "typescript": "TypeScript", "rust": "Rust", "kotlin": "Kotlin"}
SHARED_SYNTAX = {"C++": "C", "TypeScript": "JavaScript"}
TEST_LINE = re.compile(r"^(?P<code>.*?)\s*(?://|#|/\*|--|%)\s*message:\s*(?P<msg>.+?)\s*(?:\*/)?$")

def norm(name):
    return re.sub(r"[^a-z0-9]", "", name.lower())

def rule_languages():
    langs, rule = {}, None
    for y in (RULES / "crypto-asset").rglob("detect-*.yaml"):
        for line in y.read_text().splitlines():
            if m := re.match(r"\s*- id:\s*(\S+)", line):
                rule = m[1]
            elif m := re.match(r"\s*languages:\s*\[(.*)\]", line):
                langs[rule] = {OPENGREP[x.strip()] for x in m[1].split(",") if x.strip() in OPENGREP}
    return langs

def proves(t, langs, lang):
    """A test line proves a language when it is written in that language, or in one with the same call syntax."""
    return lang in langs and (t.suffix in EXTS[lang] or t.suffix in EXTS.get(SHARED_SYNTAX.get(lang), ()))

def test_lines():
    langs_of = rule_languages()
    for t in sorted((RULES / "crypto-asset").rglob("detect-*.*")):
        if t.suffix == ".yaml":
            continue
        rules = set()
        for n, line in enumerate(t.read_text().splitlines(), 1):
            if m := re.search(r"(?<!todo)ruleid:\s*(.+?)\s*$", line):
                rules = {x.strip() for x in m[1].split(",")}
            elif m := TEST_LINE.match(line):
                msgs = [x.strip() for x in m["msg"].split(",")]
                langs = set().union(*(langs_of.get(r, set()) for r in rules))
                yield t, n, m["code"], {cs.family_of(x) for x in msgs} - {None}, {norm(x) for x in msgs}, langs
                rules = set()

def covered_by(entry, lines):
    fam, regexes = cs.family_of(entry["name"]), [re.compile(r) for r in entry["symbol_patterns"]]
    for t, n, code, fams, names, _ in lines:
        if any(r.search(code) for r in regexes) and (fam in fams if fam else any(x.startswith(norm(entry["name"])) for x in names)):
            return f"{t.relative_to(RULES)}:{n}"

def coverage(patterns):
    lines = list(test_lines())
    rows = []
    for lib in tomllib.loads(patterns.read_text())["library"]:
        for a in lib.get("algorithms", []):
            for lang in lib["languages"]:
                where = covered_by(a, [x for x in lines if proves(x[0], x[5], lang)])
                rows.append({"language": lang, "library": lib["name"], "algorithm": a["name"], "family": cs.family_of(a["name"]),
                             "covered_by": where, "symbol_patterns": a["symbol_patterns"]})
    return rows

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--patterns", type=Path, default=RULES / "third_party/cipherscope-patterns.toml")
    ap.add_argument("-o", "--out", type=Path, help="write every entry, covered or not, as JSON")
    args = ap.parse_args()
    rows = coverage(args.patterns)
    for lang in sorted({r["language"] for r in rows}, key=lambda x: -sum(r["language"] == x for r in rows)):
        mine = [r for r in rows if r["language"] == lang]
        print(f"{lang:11} {sum(bool(r['covered_by']) for r in mine):>4}/{len(mine)}")
    print(f"{'total':11} {sum(bool(r['covered_by']) for r in rows):>4}/{len(rows)} (library x language x algorithm)")
    if args.out:
        args.out.write_text(json.dumps(rows, indent=1))
