"""Turn any CycloneDX CBOM into the flat cbom-result.json shape, so score-corpus.py and score-recall.py can score other tools.

Usage: flatten-cbom.py <cbom.json> <tool-name> <path-prefix-to-strip> <out.json>
"""
import importlib.util
import json
import re
import sys
from pathlib import Path

spec = importlib.util.spec_from_file_location("cbom_scan", Path(__file__).with_name("cbom-scan.py"))
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)

def relative(location, prefix):
    location = re.sub(r"^[a-z]+://", "", location)
    return location[len(prefix):].lstrip("/") if prefix and location.startswith(prefix) else location.removeprefix("./").lstrip("/")

def flatten(bom, tool, prefix):
    assets = []
    for c in bom.get("components") or []:
        if c.get("type") != "cryptographic-asset":
            continue
        cp = c.get("cryptoProperties") or {}
        alg = cp.get("algorithmProperties") or {}
        kind = cp.get("assetType") or "algorithm"
        name = c.get("name") or ""
        family = cs.family_of(name) or cs.family_of(alg.get("algorithmFamily") or "") if kind == "algorithm" else None
        locations = sorted({f"{relative(o['location'], prefix)}:{o['line']}" if o.get("line") else relative(o["location"], prefix)
                            for o in (c.get("evidence") or {}).get("occurrences") or [] if o.get("location")})
        assets.append({"type": kind, "name": name, "family": family, "locations": locations, "found_by": tool})
    return {"tool": tool, "assets": assets}

def selftest():
    bom = {"components": [
        {"type": "library", "name": "x"},
        {"type": "cryptographic-asset", "name": "SHA256", "cryptoProperties": {"assetType": "algorithm"},
         "evidence": {"occurrences": [{"location": "workspace/a/b.py", "line": 3}]}},
        {"type": "cryptographic-asset", "name": "PKCS1", "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"algorithmFamily": "RSA"}},
         "evidence": {"occurrences": [{"location": "/scan/k.pem"}, {"location": "./.github/x.py", "line": 1}]}},
        {"type": "cryptographic-asset", "name": "RSA-2048", "cryptoProperties": {"assetType": "algorithm"},
         "evidence": {"occurrences": [{"location": "filesystem:///abs/workspace/k.pem"}]}},
        {"type": "cryptographic-asset", "name": "key@1", "cryptoProperties": {"assetType": "related-crypto-material"}}]}
    got = flatten(bom, "t", "workspace")["assets"]
    assert [a["family"] for a in got] == ["SHA2", "RSA", "RSA", None], got
    assert flatten(bom, "t", "/abs/workspace")["assets"][2]["locations"] == ["k.pem"], got
    assert got[0]["locations"] == ["a/b.py:3"] and got[1]["locations"] == [".github/x.py:1", "scan/k.pem"], got

if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
        print("ok")
    else:
        src, tool, prefix, out = sys.argv[1:5]
        Path(out).write_text(json.dumps(flatten(json.loads(Path(src).read_text()), tool, prefix), indent=1))
