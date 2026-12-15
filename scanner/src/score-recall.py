#!/usr/bin/env python3
"""Score cbom-result.json against ground-truth.json. Unit = (family, file).
found = same family in the same file. partial = same file and line, other family. missed = neither."""
import json
import re
import sys
from pathlib import Path

FAMILY_RULES = [
    ("HMAC", r"hmac|\bhs(256|384|512)\b"),
    ("ECDSA", r"ecdsa|\bec\b|secp|prime256|p-256|p-384"),
    ("EDDSA", r"ed25519|ed448|eddsa"),
    ("RSA", r"rsa|\brs(256|384|512)\b|\bps(256|384|512)\b"),
    ("MD5", r"md5"),
    ("AES", r"aes"),
    ("ARGON2", r"argon2"),
    ("SHA1", r"sha-?1\b"),
    ("SHA2", r"sha-?(2|224|256|384|512)"),
    ("DES", r"\b3?des"),
]


def family_of(asset):
    if asset.get("type") in ("related-crypto-material", "certificate"):
        return "KEY"
    if asset.get("family"):
        return asset["family"]
    text = f"{asset.get('name') or ''} {asset.get('family') or ''}".lower()
    return next((fam for fam, rx in FAMILY_RULES if re.search(rx, text)), text.upper().strip())


def split_location(loc):
    path, _, line = loc.rpartition(":")
    return (path, int(line)) if line.isdigit() else (loc, None)


def score(truth, result):
    reported = []
    for a in result["assets"]:
        for loc in a["locations"]:
            path, line = split_location(loc)
            reported.append((family_of(a), path, line, a["name"], a["found_by"]))
    rows = []
    for t in truth["assets"]:
        same_file = [r for r in reported if r[1] == t["file"]]
        hit = [r for r in same_file if r[0] == t["family"]]
        near = [r for r in same_file if r[2] in t["lines"]]
        verdict = "found" if hit else "partial" if near else "missed"
        rows.append({**t, "verdict": verdict, "tool": sorted({f"{r[3]} ({r[4]})" for r in hit or near})})
    truth_files = {t["file"] for t in truth["assets"]} | {n["file"] for n in truth.get("not_scored", [])}
    extra = sorted({f"{r[1]}:{r[2]} {r[3]} ({r[4]})" for r in reported if r[1] not in truth_files})
    n = len(rows)
    count = {v: sum(r["verdict"] == v for r in rows) for v in ("found", "partial", "missed")}
    return {"target": truth["target"], "expected": n, **count,
            "recall_found": round(count["found"] / n, 3) if n else None,
            "recall_found_or_partial": round((count["found"] + count["partial"]) / n, 3) if n else None,
            "rows": rows, "extra_outside_ground_truth": extra}


def selftest():
    assert family_of({"type": "algorithm", "name": "sha256WithRSAEncryption"}) == "RSA"
    assert family_of({"type": "algorithm", "name": "HmacSHA256"}) == "HMAC"
    assert family_of({"type": "algorithm", "name": "SHA256withECDSA"}) == "ECDSA"
    assert family_of({"type": "algorithm", "name": "sha-256", "family": "SHA-2"}) == "SHA2"
    assert family_of({"type": "algorithm", "name": "aes-128-ecb"}) == "AES"
    assert family_of({"type": "related-crypto-material", "name": "RSA-1024 public-key"}) == "KEY"
    truth = {"target": "t", "assets": [
        {"family": "MD5", "file": "a.ts", "lines": [3]},
        {"family": "HMAC", "file": "a.ts", "lines": [4]},
        {"family": "RSA", "file": "b.ts", "lines": [1]}]}
    result = {"assets": [
        {"type": "algorithm", "name": "md5", "locations": ["a.ts:3"], "found_by": "x"},
        {"type": "algorithm", "name": "sha-256", "family": "SHA-2", "locations": ["a.ts:4", "c.ts:9"], "found_by": "x"}]}
    s = score(truth, result)
    assert [r["verdict"] for r in s["rows"]] == ["found", "partial", "missed"], s["rows"]
    assert s["extra_outside_ground_truth"] == ["c.ts:9 sha-256 (x)"]
    print("selftest ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
        sys.exit()
    truth_path, result_path, out_path = map(Path, sys.argv[1:4])
    s = score(json.loads(truth_path.read_text()), json.loads(result_path.read_text()))
    out_path.write_text(json.dumps(s, indent=2))
    print(f"{s['target']}: found {s['found']}/{s['expected']}, partial {s['partial']}, missed {s['missed']}, "
          f"extra {len(s['extra_outside_ground_truth'])}")
