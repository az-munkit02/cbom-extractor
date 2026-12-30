#!/usr/bin/env python3
"""CBOM extractor. Input: a repo folder (source code). Output: cbom.cdx.json + cbom-result.json."""
import argparse
import json
import os
import re
import shutil
import subprocess
import uuid
from collections import Counter
from datetime import date
from pathlib import Path

SKIP_DIRS = {".git", "node_modules"}
# ponytail: test dirs by name; "it" (Maven src/it) also hits an Italian locale dir, harmless for crypto.
TEST_DIRS = {"test", "tests", "__tests__", "spec", "it"}
FOUND_BY = "cbom-extractor:found_by"
EXECUTED_BY = "cbom-extractor:executed_by"
DEPENDENCY = "cbom-extractor:dependency"
ADVISORY = "cbom-extractor:advisory"
LOCKFILES = ("package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml")
RULES = os.environ.get("CBOM_RULES", "/opt/cbom/rules/crypto-asset")
LEG_TIMEOUT_S = int(os.environ.get("CBOM_LEG_TIMEOUT_S", "900"))
# Per rule and file. Measured 2026-12-29 in the amd64 image on bighelp, 2 scans each: the 5 s default skipped 15 and 16 files, a different set each scan; 30 s skipped 0 in the same scan time.
OPENGREP_TIMEOUT_S = 30
# A file that timed out in the full scan is scanned again on one job. Measured 2026-12-29: bighelp 00-vendor-zod-prelude-core.js timed out at 30 s in the full scan and takes 0.9 s alone.
OPENGREP_RETRY_TIMEOUT_S = 120
NAME_ONLY = "name only: the file imports no known crypto library, so code may not use this algorithm"
status = {}
skipped = []

def run(leg, cmd, log_path, cwd=None, timeout=LEG_TIMEOUT_S):
    with open(log_path, "w") as log:
        try:
            code = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=cwd, timeout=timeout).returncode
            status[leg] = "ok" if code == 0 else f"exit {code}"
        except subprocess.TimeoutExpired:
            status[leg] = f"timeout after {timeout}s"
        except FileNotFoundError:
            status[leg] = "not installed"

def primitive_of(name):
    low, family = name.lower(), family_of(name)
    if family == "RSA" and re.search(RSA_SIGNATURE, low):
        return "signature"
    return FAMILY_PRIMITIVES.get(family) or next((p for p, rx in PRIMITIVES if re.search(rx, low)), "other")

def skipped_files(errors):
    found = {}
    for e in errors:
        path = (e.get("path") or "").removeprefix("./")
        if not path:
            continue
        kind = e["type"] if isinstance(e["type"], str) else e["type"][0]
        if kind == "Timeout" or "Limit_reached" in str(e.get("message", "")):
            found[path] = "timeout"
        else:
            found.setdefault(path, "parse error")
    return [{"file": f, "reason": r} for f, r in sorted(found.items())]

def merge_retry(data, retry, files):
    again = set(files)
    keep = lambda items: [x for x in items if (x.get("path") or "").removeprefix("./") not in again]
    return {**data, "results": keep(data.get("results", [])) + retry.get("results", []),
            "errors": keep(data.get("errors", [])) + retry.get("errors", [])}

def retry_timeouts(repo, legs, data):
    files = [s["file"] for s in skipped_files(data.get("errors", [])) if s["reason"] == "timeout"]
    if not files:
        return data
    out = legs / "opengrep-retry.json"
    run("opengrep-retry", ["opengrep", "scan", "--config", RULES, "--json", f"--json-output={out}", "--quiet", "--no-git-ignore",
                           "--jobs=1", f"--timeout={OPENGREP_RETRY_TIMEOUT_S}", "--", *files], legs / "opengrep-retry.log", cwd=repo)
    return merge_retry(data, json.loads(out.read_text()), files) if out.exists() else data

def opengrep_leg(repo, legs):
    out = legs / "opengrep.json"
    run("opengrep", ["opengrep", "scan", "--config", RULES, "--json", f"--json-output={out}", "--quiet", "--no-git-ignore",
                       f"--timeout={OPENGREP_TIMEOUT_S}", *[f"--exclude={d}" for d in sorted(TEST_DIRS)], "."],
        legs / "opengrep.log", cwd=repo)
    if not out.exists():
        return []
    data = retry_timeouts(repo, legs, json.loads(out.read_text()))
    skipped.extend(skipped_files(data.get("errors", [])))
    results = data.get("results", [])
    django_hashers(results)
    imports = crypto_import_check(repo)
    groups, confirmed = {}, set()
    rule_of = lambda r: r["check_id"].rsplit(".", 1)[-1]
    defaulted = {(r["path"].removeprefix("./"), r["start"]["line"]) for r in results if rule_of(r) in LIBRARY_DEFAULTS}
    for r in results:
        name = r["extra"]["message"].strip()
        # opengrep 1.11.5 also emits a copy of a named-capture match with the metavariable left unfilled.
        if re.search(r"\$[A-Z][A-Z0-9_]*", name):
            continue
        by = (r["extra"].get("metadata") or {}).get("executed_by")
        occ = (r["path"].removeprefix("./"), r["start"]["line"])
        rule, dep, adv = rule_of(r), None, None
        if rule == "crypto-literal-algorithm" and occ in defaulted:
            continue
        if rule in LIBRARY_DEFAULTS:
            entry = LIBRARY_DEFAULTS[rule]
            pkg = entry["package"]
            version, where = package_version(repo, occ[0], pkg) if entry["ecosystem"] == "npm" else (None, None)
            lib = library_default(rule, version) or {}
            name, adv = lib.get("name", name), lib.get("advisory")
            dep = (f"{pkg}@{version} ({where})" if version else f"{pkg}: no lockfile or package.json names a version"
                   ) if entry["ecosystem"] == "npm" else pkg
        groups.setdefault((name.lower(), by, dep, adv), (name, set()))[1].add(occ)
        if not r["check_id"].endswith("crypto-literal-algorithm") or imports(occ[0]):
            confirmed.add((name.lower(), by, occ))
    # A KMS rule and the plain literal rule can both match one string: keep only the KMS one.
    claimed = {(key, o) for (key, by, *_), (_, occ) in groups.items() if by for o in occ}
    return [{
        "type": "cryptographic-asset",
        "bom-ref": f"opengrep:{key}" + (f"@{by}" if by else ""),
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive_of(name)}},
        "evidence": {"occurrences": [{"location": loc, "line": line} | ({} if (key, by, (loc, line)) in confirmed else
                                     {"additionalContext": NAME_ONLY}) for loc, line in sorted(keep)]},
        "properties": [{"name": FOUND_BY, "value": "opengrep"}] + [{"name": k, "value": v} for k, v in
                                                                   ((EXECUTED_BY, by), (DEPENDENCY, dep), (ADVISORY, adv)) if v],
    } for (key, by, dep, adv), (name, occ) in groups.items() if (keep := {o for o in occ if by or (key, o) not in claimed})]

def package_version(repo, path, pkg):
    """(version, file it came from) of npm package pkg for the file at path: the nearest lockfile that names it,
    else the lowest version of the nearest package.json range. (None, None) if none names it."""
    here = Path(path).parent
    dirs = [here, *here.parents]
    for d in dirs:
        for lock in LOCKFILES:
            f = repo / d / lock
            if f.is_file() and (v := locked_version(f, pkg)):
                return v, (d / lock).as_posix()
    for d in dirs:
        f = repo / d / "package.json"
        try:
            deps = json.loads(f.read_text()) if f.is_file() else {}
        except (ValueError, OSError):
            continue
        spec = next((deps[k][pkg] for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies")
                     if isinstance(deps.get(k), dict) and isinstance(deps[k].get(pkg), str)), "")
        if m := re.search(r"\d+\.\d+\.\d+", spec):
            return m.group(), f"{(d / 'package.json').as_posix()} {spec}, no lockfile"
    return None, None

def locked_version(f, pkg):
    text = f.read_text(errors="ignore")
    if f.suffix == ".json":
        try:
            lock = json.loads(text)
        except ValueError:
            return None
        entry = lock.get("packages", {}).get(f"node_modules/{pkg}") or lock.get("dependencies", {}).get(pkg) or {}
        return entry.get("version")
    p = re.escape(pkg)
    if f.name == "yarn.lock":
        m = re.search(rf'(?m)^(?=[^\s#])[^\n]*?(?<![^\s,"]){p}@[^\n]*:\n(?:[ \t]+[^\n]*\n)*?[ \t]+version:? "?([^"\s]+)', text)
        return m and m.group(1)
    m = re.search(rf"(?m)^[ \t]+/?{p}(?:[@/](\d[^:\s(]*):|:(?: (\d[^\s(]*)|\n[ \t]+specifier:[^\n]*\n[ \t]+version: (\d[^\s(]*)))", text)
    return m and next(g for g in m.groups() if g)

def library_default(rule, version):
    """The library-defaults.json entry of rule for this version: the name and the advisory of the default algorithm."""
    entry = LIBRARY_DEFAULTS.get(rule)
    if entry and len(entry["versions"]) == 1:
        return entry["versions"][0]
    v = version and re.match(r"(\d+)\.(\d+)\.(\d+)", version)
    if not entry or not v:
        return None
    v = tuple(map(int, v.groups()))
    return next(x for x in entry["versions"] if x["below"] is None or v < tuple(map(int, x["below"].split("."))))

def crypto_import_check(repo):
    """Returns path -> bool: does the file import a known crypto library (scanner/rules/crypto-imports.json)?
    Languages without patterns pass, so a missing list never hides a finding."""
    gate_file = Path(RULES).parent / "crypto-imports.json"
    gate = json.loads(gate_file.read_text()) if gate_file.exists() else {}
    by_ext = {e: [re.compile(rx, re.M) for rx in v["patterns"]] for k, v in gate.items() if not k.startswith("_") for e in v["exts"]}
    cache = {}

    def imports(path):
        if path not in cache:
            rxs = by_ext.get(Path(path).suffix.lower())
            text = (repo / path).read_text(errors="ignore") if rxs else ""
            cache[path] = rxs is None or any(rx.search(text) for rx in rxs)
        return cache[path]
    return imports

# Django hasher classes (django/contrib/auth/hashers.py, main, read 2026-12-15). Argon2 uses Type.ID there.
DJANGO_HASHERS = {"PBKDF2PasswordHasher": "PBKDF2-SHA256", "PBKDF2SHA1PasswordHasher": "PBKDF2-SHA1",
                  "Argon2PasswordHasher": "Argon2id", "BCryptSHA256PasswordHasher": "bcrypt-SHA256",
                  "BCryptPasswordHasher": "bcrypt", "ScryptPasswordHasher": "scrypt", "MD5PasswordHasher": "MD5"}

def django_hashers(results):
    """make_password() uses the first PASSWORD_HASHERS entry, so name both after it."""
    # ponytail: first setting outside a test-named file wins; per-module settings resolution if repos need it.
    hits = [r for r in results if r["check_id"].endswith("django-password-hashers")]
    first = next((r for r in hits if "test" not in r["path"].lower()), hits[0] if hits else None)
    if not first:
        return
    cls = first["extra"]["message"].strip().rpartition(".")[2]
    for r in results:
        if r["check_id"].endswith(("django-password-hashers", "django-make-password")):
            r["extra"]["message"] = DJANGO_HASHERS.get(cls, cls)

def cipherscope_leg(repo, legs):
    out = legs / "cipherscope.jsonl"
    run("cipherscope", ["cipherscope", "--roots", ".", "--output", str(out)], legs / "cipherscope.log", cwd=repo)
    if not out.exists():
        return []
    groups = {}
    for row in out.read_text().splitlines():
        f = json.loads(row)
        path = f["path"].removeprefix("./")
        if f["assetType"] != "algorithm" or (SKIP_DIRS | TEST_DIRS).intersection(Path(path).parts):
            continue
        meta = f.get("metadata") or {}
        size = meta.get("keySize")
        extra = size or meta.get("curve")
        name = f"{f['identifier']}-{extra}" if extra else f["identifier"]
        groups.setdefault(name.lower(), (name, size, set()))[2].add((path, f["evidence"]["line"]))
    return [{
        "type": "cryptographic-asset",
        "bom-ref": f"cipherscope:{key}",
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
            "primitive": primitive_of(name), **({"parameterSetIdentifier": str(size)} if size else {})}},
        "evidence": {"occurrences": [{"location": loc, "line": line} for loc, line in sorted(occ)]},
        "properties": [{"name": FOUND_BY, "value": "cipherscope"}],
    } for key, (name, size, occ) in groups.items()]

# Order matters: first match wins (ecdsa before dsa, sha256withrsa -> RSA, ml-dsa before dsa,
# rsa before ecdsa so rsa-oaep-256 is not read as curve p-256, password hashes before HMAC and SHA
# so pbkdf2-hmac-sha256 is PBKDF2).
FAMILIES = [
    ("ML-DSA", r"ml-?dsa|dilithium"), ("ML-KEM", r"ml-?kem|kyber|xwing"), ("SLH-DSA", r"slh-?dsa|sphincs"),
    ("BCRYPT", r"bcrypt|password-hash"), ("ARGON2", r"argon2"), ("SCRYPT", r"scrypt"), ("PBKDF2", r"pbkdf2"), ("HKDF", r"^hkdf"),
    ("ECDH", r"ecies|dhkem|hpke"),
    ("HMAC", r"hmac|^hs(256|384|512)$"),
    ("RSA", r"rsa|^(rs|ps)(256|384|512)$"),
    ("ECDH", r"ecdh|x25519|x448|curve(25519|448)|p-?(256|384|521)-?key-?agreement"),
    ("EDDSA", r"ed25519|ed448|eddsa|edwards25519"),
    ("ECDSA", r"ecdsa|^ecc?\b|^ec-?hsm\b|^ecpublickey$|^es(256|384|512|256k)$|sec[pg]|prime256|brainpool|p-?(224|256|384|521)\b"),
    ("DSA", r"^dsa\b|withdsa|^dss"),
    ("DH", r"^dh\b|diffie"),
    ("MD5", r"md5"),
    ("SHA224", r"sha-?224|sha512/224|sha3[-_]224"),
    ("SHA3", r"sha-?3([-_]?(224|256|384|512))?\b|keccak"),
    ("SHA1", r"sha-?1(\b|with)"),
    ("SHA2", r"sha-?(2|256|384|512)"),
    ("3DES", r"3des|des3|tripledes|desede|des-?ede|tdea"),
    ("DES", r"^des\b"),
    ("AES", r"aes|rijndael|^a(128|192|256)(gcm|kw|cbc)"), ("RC4", r"rc4|arcfour"), ("RC2", r"rc2"), ("BLOWFISH", r"blowfish|^bf\b"), ("CHACHA20", r"chacha"), ("SM4", r"^sm4\b"),
]
# Values from the CycloneDX 1.7 schema, cryptoProperties.algorithmProperties.primitive. PRIMITIVES names only what has no family.
FAMILY_PRIMITIVES = {
    "ML-DSA": "signature", "SLH-DSA": "signature", "ECDSA": "signature", "EDDSA": "signature", "DSA": "signature", "RSA": "pke",
    "ML-KEM": "kem", "ECDH": "key-agree", "DH": "key-agree", "HMAC": "mac",
    "BCRYPT": "kdf", "ARGON2": "kdf", "SCRYPT": "kdf", "PBKDF2": "kdf", "HKDF": "kdf",
    "MD5": "hash", "SHA1": "hash", "SHA224": "hash", "SHA2": "hash", "SHA3": "hash",
    "AES": "block-cipher", "3DES": "block-cipher", "DES": "block-cipher", "RC2": "block-cipher", "BLOWFISH": "block-cipher", "SM4": "block-cipher",
    "RC4": "stream-cipher", "CHACHA20": "stream-cipher",
}
RSA_SIGNATURE = r"withrsa|sign|^(rs|ps)\d|rsassa|pss|^rsasha"
PRIMITIVES = [
    ("drbg", r"prng|drbg"),
    ("xof", r"shake"),
    ("mac", r"hmac|^hs\d"),
    ("signature", r"with(rsa|ecdsa|dsa)|^(rs|es|ps)\d|ecdsa|ed25519|ed448|eddsa|rsassa"),
    ("pke", r"^rsa"),
    ("kdf", r"argon|pbkdf|bcrypt|scrypt|password_hash|^crypt$"),
    ("key-agree", r"ecdh|^dh$|diffiehellman|x25519|x448|xdh"),
    ("block-cipher", r"aes|des|rc2|blowfish|camellia"),
    ("stream-cipher", r"rc4|arcfour|chacha"),
    ("hash", r"md\d|sha"),
]
POLICY = json.loads((Path(RULES).parent / "policy.json").read_text())
LIBRARY_DEFAULTS = {k: v for k, v in json.loads((Path(RULES).parent / "library-defaults.json").read_text()).items()
                    if not k.startswith("_")}
REFS = {k: v["title"] for k, v in POLICY["sources"].items()} | POLICY["text"]
POLICY_DATE = date.today().isoformat()

def cite(template):
    return template.format(**REFS)

def strength_of(family, name, size):
    low = (name or "").lower().replace("_", "-")
    st = POLICY["strength"]
    if family == "RSA" and size:
        return next(b for below, b in st["rsa"]["levels"] if below is None or size < below), None, cite(st["rsa"]["source"])
    if family in ("ECDSA", "ECDH"):
        m = re.search(r"(?:p-?|secp|prime|brainpoolp)(\d{3})", low)
        if m:
            f = int(m.group(1))
            return next((b for lim, b in st["ecc"]["levels"] if f >= lim), st["ecc"]["below"]), None, cite(st["ecc"]["source"])
    if family == "AES":
        m = re.search(r"aes-?(?:[a-z]+-)?(128|192|256)\b|^a(128|192|256)(?:gcm|kw|cbc)", low) \
            or re.match(r"(128|192|256)$", str(size or ""))
        if m:
            bits = next(g for g in m.groups() if g)
            return bits, st["aes"]["pq_category"][bits], cite(st["aes"]["source"])
    if family in ("SHA1", "SHA224"):
        bits, cat = st["hash"]["levels"][family]
        return bits, cat, cite(st["hash"]["source"])
    if family in ("SHA2", "SHA3"):
        m = re.search(r"(256|384|512)", low)
        if m:
            bits, cat = st["hash"]["levels"][m.group(1)]
            return bits, cat, cite(st["hash"]["source"])
    if family in ("ML-DSA", "ML-KEM"):
        m = re.search(r"(44|65|87|512|768|1024)\b", low)
        if m:
            bits, cat = st["pqc"]["levels"][m.group(1)]
            return bits, cat, cite(st["pqc"]["source"][family])
    return None, None, None

def family_of(name):
    low = (name or "").lower().replace("_", "-")
    return next((fam for fam, rx in FAMILIES if re.search(rx, low)), None)

def assess(family, name, size):
    verdict = lambda row: (row["status"], cite(row["note"]), cite(row["source"]))
    row, weak = POLICY["families"].get(family), POLICY["overrides"]["weak_key"]
    low = (name or "").lower()
    bits = strength_of(family, name, size)[0]
    if family == "RSA" and size and size < weak["rsa_min_size"] or family == "ECDSA" and size and size < weak["ecdsa_min_size"] \
            or bits in weak["weak_strength"]:
        return verdict(weak)
    if re.search(r"(sha-?1|md5)-?with|signature\w*(sha1|md5)$", low):
        return verdict(POLICY["overrides"]["weak_signature_hash"])
    if family == "AES" and "ecb" in low:
        return verdict(POLICY["overrides"]["aes_ecb"])
    if not row:
        return "not-assessed", "", ""
    steps = POLICY["timelines"].get(row.get("timeline"), {}).get("steps", [])
    status = next((t["status"] for t in reversed(steps) if t["from"] <= POLICY_DATE), row["status"])
    return status, cite(row["note"]), cite(row["source"])

def flat_asset(c):
    cp = c.get("cryptoProperties", {})
    alg = cp.get("algorithmProperties", {})
    occ = c.get("evidence", {}).get("occurrences", [])
    psi = str(alg.get("parameterSetIdentifier") or "")
    size = int(psi) if psi.isdigit() else None
    family = alg.get("algorithmFamily") or family_of(c.get("name"))
    m = family == "RSA" and not size and re.search(r"rsa[\w-]*?(?<!\d)(1024|2048|3072|4096|8192)(?!\d)", (c.get("name") or "").lower())
    size = int(m.group(1)) if m else size
    status, note, source = assess(family, c.get("name"), size)
    props = {p.get("name"): p.get("value") for p in c.get("properties", [])}
    bits, pq_cat, bits_source = strength_of(family, c.get("name"), size)
    return {
        "type": cp.get("assetType"),
        "name": c.get("name"),
        "family": family,
        "size": size,
        "status": status,
        "note": note,
        "source": source,
        "strength_bits": bits,
        "pq_category": pq_cat,
        "strength_source": bits_source,
        "primitive": alg.get("primitive"),
        "nist_quantum_level": alg.get("nistQuantumSecurityLevel"),
        "locations": sorted({f"{o.get('location')}:{o['line']}" if o.get("line") else o.get("location") for o in occ}),
        "unconfirmed_locations": sorted({f"{o.get('location')}:{o['line']}" for o in occ if o.get("additionalContext") == NAME_ONLY}),
        "found_by": props.get(FOUND_BY),
        "executed_by": props.get(EXECUTED_BY),
        "dependency": props.get(DEPENDENCY),
        "advisory": props.get(ADVISORY),
    }

def drop_defaulted(cipherscope, opengrep):
    named = {(family_of(c["name"]), o["location"], o["line"]) for c in opengrep
             if any(p["name"] == DEPENDENCY for p in c["properties"]) for o in c["evidence"]["occurrences"]}
    kept = []
    for c in cipherscope:
        occ = [o for o in c["evidence"]["occurrences"] if (family_of(c["name"]), o["location"], o["line"]) not in named]
        if occ:
            kept.append({**c, "evidence": {"occurrences": occ}})
    return kept

def merge(components, repo_name):
    seen, out = set(), []
    for c in components:
        ref = c.get("bom-ref") or str(uuid.uuid4())
        while ref in seen:
            ref += "+"
        seen.add(ref)
        out.append({**c, "bom-ref": ref})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {"tools": {"components": [{"type": "application", "name": "cbom-extractor"}]},
                     "component": {"type": "application", "name": repo_name}},
        "components": out,
    }

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default="/src", help="repo folder (default /src)")
    ap.add_argument("-o", "--out", default="/out", help="output folder (default /out)")
    ap.add_argument("--policy-date", type=date.fromisoformat, default=date.today(), help="judge status as of this day, YYYY-MM-DD (default today)")
    args = ap.parse_args()
    global POLICY_DATE
    POLICY_DATE = args.policy_date.isoformat()
    repo, out = Path(args.repo), Path(args.out).resolve()
    legs = out / "legs"
    if legs.exists():
        shutil.rmtree(legs)
    for name in ("cbom.cdx.json", "cbom-result.json"):
        (out / name).unlink(missing_ok=True)
    legs.mkdir(parents=True)

    found = opengrep_leg(repo, legs)
    components = found + drop_defaulted(cipherscope_leg(repo, legs), found)

    bom = merge(components, repo.name)
    (out / "cbom.cdx.json").write_text(json.dumps(bom, indent=2))
    assets = [flat_asset(c) for c in bom["components"]]
    result = {
        "input": {"repo": repo.name, "policy_date": POLICY_DATE},
        "legs": status,
        "skipped_files": skipped,
        "bom": "cbom.cdx.json",
        "summary": dict(Counter(a["type"] for a in assets)),
        "status": dict(Counter(a["status"] for a in assets)),
        "name_only_assets": sum(1 for a in assets if a["unconfirmed_locations"] and a["unconfirmed_locations"] == a["locations"]),
        "advisories": dict(Counter(a["advisory"] for a in assets if a["advisory"])),
        "assets": assets,
    }
    (out / "cbom-result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps({"legs": status, "skipped_files": dict(Counter(x["reason"] for x in skipped)), "summary": result["summary"], "status": result["status"],
                      "found_by": dict(Counter(a["found_by"] for a in assets))}))

if __name__ == "__main__":
    main()
