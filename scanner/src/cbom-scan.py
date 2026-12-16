#!/usr/bin/env python3
"""CBOM extractor. Input: a repo folder (source code). Output: cbom.cdx.json + cbom-result.json."""
import argparse
import json
import os
import re
import subprocess
import uuid
from collections import Counter
from pathlib import Path

SKIP_DIRS = {".git", "node_modules"}
# ponytail: test dirs by name; "it" (Maven src/it) also hits an Italian locale dir, harmless for crypto.
TEST_DIRS = {"test", "tests", "__tests__", "spec", "it"}
# Scope: source code only. Docs, configs and standalone key files are out (decided 2026-12-08).
CODE_EXTS = {".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".java", ".kt", ".kts", ".scala", ".go", ".rs",
             ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".cs", ".php", ".rb", ".swift", ".dart", ".sh", ".bash"}
PEM_RE = re.compile(r"-----BEGIN ([A-Z0-9 ]+)-----")
MAX_FILE_BYTES = 1_000_000
FOUND_BY = "cbom-extractor:found_by"
EXECUTED_BY = "cbom-extractor:executed_by"
RULES = os.environ.get("CBOM_RULES", "/opt/cbom/rules/crypto-asset")
LEG_TIMEOUT_S = int(os.environ.get("CBOM_LEG_TIMEOUT_S", "900"))
NAME_ONLY = "name only: the file imports no known crypto library, so code may not use this algorithm"
PRIMITIVES = [
    ("mac", r"hmac|^hs\d"),
    ("signature", r"with(rsa|ecdsa|dsa)|^(rs|es|ps)\d|ecdsa|ed25519|ed448|eddsa|rsassa"),
    ("pke", r"^rsa"),
    ("kdf", r"argon|pbkdf|bcrypt|scrypt|password_hash|^crypt$"),
    ("key-agree", r"ecdh|^dh$|diffiehellman|x25519|x448|xdh"),
    ("block-cipher", r"aes|des|rc2|blowfish|camellia"),
    ("stream-cipher", r"rc4|arcfour|chacha"),
    ("hash", r"md\d|sha"),
]
status = {}

def run(leg, cmd, log_path, cwd=None, timeout=LEG_TIMEOUT_S):
    with open(log_path, "w") as log:
        try:
            code = subprocess.run(cmd, stdout=log, stderr=subprocess.STDOUT, cwd=cwd, timeout=timeout).returncode
            status[leg] = "ok" if code == 0 else f"exit {code}"
        except subprocess.TimeoutExpired:
            status[leg] = f"timeout after {timeout}s"

def primitive_of(name):
    low = name.lower()
    return next((p for p, rx in PRIMITIVES if re.search(rx, low)), "other")

def opengrep_leg(repo, legs):
    out = legs / "opengrep.json"
    run("opengrep", ["opengrep", "scan", "--config", RULES, "--json", f"--json-output={out}", "--quiet",
                       *[f"--exclude={d}" for d in sorted(TEST_DIRS)], "."],
        legs / "opengrep.log", cwd=repo)
    if not out.exists():
        return []
    results = json.loads(out.read_text()).get("results", [])
    django_hashers(results)
    imports = crypto_import_check(repo)
    groups, confirmed = {}, set()
    for r in results:
        name = r["extra"]["message"].strip()
        # opengrep 1.11.5 also emits a copy of a named-capture match with the metavariable left unfilled.
        if re.search(r"\$[A-Z][A-Z0-9_]*", name):
            continue
        by = (r["extra"].get("metadata") or {}).get("executed_by")
        occ = (r["path"].removeprefix("./"), r["start"]["line"])
        groups.setdefault((name.lower(), by), (name, set()))[1].add(occ)
        if not r["check_id"].endswith("crypto-literal-algorithm") or imports(occ[0]):
            confirmed.add((name.lower(), by, occ))
    # A KMS rule and the plain literal rule can both match one string: keep only the KMS one.
    claimed = {(key, o) for (key, by), (_, occ) in groups.items() if by for o in occ}
    return [{
        "type": "cryptographic-asset",
        "bom-ref": f"opengrep:{key}" + (f"@{by}" if by else ""),
        "name": name,
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": primitive_of(name)}},
        "evidence": {"occurrences": [{"location": loc, "line": line} | ({} if (key, by, (loc, line)) in confirmed else
                                     {"additionalContext": NAME_ONLY}) for loc, line in sorted(keep)]},
        "properties": [{"name": FOUND_BY, "value": "opengrep"}] + ([{"name": EXECUTED_BY, "value": by}] if by else []),
    } for (key, by), (name, occ) in groups.items() if (keep := {o for o in occ if by or (key, o) not in claimed})]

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

def openssl_text(pem, label):
    if "CERTIFICATE" in label:
        cmd = ["openssl", "x509", "-noout", "-text"]
    elif "PUBLIC" in label:
        cmd = ["openssl", "pkey", "-pubin", "-noout", "-text"]
    else:
        cmd = ["openssl", "pkey", "-noout", "-text", "-passin", "pass:"]
    r = subprocess.run(cmd, input=pem, capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""

def pem_block(text, start, label):
    end = text.find(f"-----END {label}-----", start)
    if end < 0:
        return ""
    lo, hi = text.rfind("\n", 0, start) + 1, text.find("\n", end)
    pieces = []
    for raw in text[lo:hi if hi >= 0 else len(text)].splitlines():
        # String literals in code: keep only what is inside quotes. Never strip "+": base64 uses it.
        pieces.append("".join(re.findall(r"[\"'`]([^\"'`]*)[\"'`]", raw)) or raw)
    lines = []
    for line in "\n".join(pieces).replace("\\n", "\n").splitlines():
        header = re.search(r"-----(BEGIN|END) [A-Z0-9 ]+-----", line)
        line = header.group(0) if header else line.strip().strip("\"'`")
        if line:
            lines.append(line)
    return "\n".join(lines) + "\n"

def key_algorithm(label, text):
    for name in ("RSA", "EC", "DSA", "OPENSSH", "PGP"):
        if label.startswith(name + " "):
            return name
    if "modulus" in text.lower() or "rsaEncryption" in text:
        return "RSA"
    if "ASN1 OID" in text or "id-ecPublicKey" in text:
        return "EC"
    for name in ("ED25519", "ED448", "X25519", "X448"):
        if name in text.upper():
            return name
    return None

def key_component(rel, line, label, text):
    size = re.search(r"Public-Key: \((\d+) bit|Private-Key: \((\d+) bit", text)
    size = int(next(g for g in size.groups() if g)) if size else None
    algorithm = key_algorithm(label, text)
    props = {"format": "PEM"}
    if "CERTIFICATE" in label:
        asset_type = "certificate"
        sig = re.search(r"Signature Algorithm: (\S+)", text)
        name = f"X.509 certificate ({sig.group(1)})" if sig else "X.509 certificate"
        props = {"certificateFormat": "X.509"}
        for field, key in (("Subject:", "subjectName"), ("Issuer:", "issuerName"), ("Not After :", "notValidAfter")):
            m = re.search(re.escape(field) + r"\s*(.+)", text)
            if m:
                props[key] = m.group(1).strip()
        crypto = {"assetType": asset_type, "certificateProperties": props}
    else:
        kind = ("private-key" if "PRIVATE" in label else "public-key" if "PUBLIC" in label
                else "signature" if "SIGNATURE" in label else "unknown")
        name = " ".join(x for x in (f"{algorithm}-{size}" if algorithm and size else algorithm, kind) if x)
        props.update({"type": kind, **({"size": size} if size else {})})
        crypto = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": props}
    return {
        "type": "cryptographic-asset",
        "bom-ref": f"file-scan:{rel}:{line}",
        "name": name,
        "cryptoProperties": crypto,
        "evidence": {"occurrences": [{"location": rel, "line": line}]},
        "properties": [{"name": FOUND_BY, "value": "file-scan"}],
    }

def walk(repo):
    for p in repo.rglob("*"):
        if p.is_file() and p.suffix.lower() in CODE_EXTS and not (SKIP_DIRS | TEST_DIRS).intersection(p.relative_to(repo).parts) and p.stat().st_size <= MAX_FILE_BYTES:
            yield p

def file_scan_leg(repo):
    comps = []
    for path in walk(repo):
        rel = str(path.relative_to(repo))
        data = path.read_bytes()
        if b"-----BEGIN" in data:
            text = data.decode("utf-8", "ignore")
            for m in PEM_RE.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                details = openssl_text(pem_block(text, m.start(), m.group(1)), m.group(1))
                comps.append(key_component(rel, line, m.group(1), details))
    return comps

# Order matters: first match wins (ecdsa before dsa, sha256withrsa -> RSA, ml-dsa before dsa,
# rsa before ecdsa so rsa-oaep-256 is not read as curve p-256, password hashes before HMAC and SHA
# so pbkdf2-hmac-sha256 is PBKDF2).
FAMILIES = [
    ("ML-DSA", r"ml-?dsa|dilithium"), ("ML-KEM", r"ml-?kem|kyber|xwing"), ("SLH-DSA", r"slh-?dsa|sphincs"),
    ("BCRYPT", r"bcrypt|password-hash"), ("ARGON2", r"argon2"), ("SCRYPT", r"scrypt"), ("PBKDF2", r"pbkdf2"),
    ("ECDH", r"ecies|dhkem|hpke"),
    ("HMAC", r"hmac|^hs(256|384|512)$"),
    ("RSA", r"rsa|^(rs|ps)(256|384|512)$"),
    ("ECDH", r"ecdh|x25519|x448|curve(25519|448)"),
    ("EDDSA", r"ed25519|ed448|eddsa|edwards25519"),
    ("ECDSA", r"ecdsa|^ecc?\b|^ec-?hsm\b|^ecpublickey$|^es(256|384|512|256k)$|sec[pg]|prime256|brainpool|p-?(224|256|384|521)\b"),
    ("DSA", r"^dsa\b|withdsa|^dss"),
    ("DH", r"^dh\b|diffie"),
    ("MD5", r"md5"),
    ("SHA224", r"sha-?224|sha512/224|sha3-224"),
    ("SHA3", r"sha3[-_]?(224|256|384|512)\b|keccak"),
    ("SHA1", r"sha-?1(\b|with)"),
    ("SHA2", r"sha-?(2|256|384|512)"),
    ("3DES", r"3des|des3|tripledes|desede|des-?ede|tdea"),
    ("DES", r"^des\b"),
    ("AES", r"aes|rijndael|^a(128|192|256)(gcm|kw|cbc)"), ("RC4", r"rc4|arcfour"), ("RC2", r"rc2"), ("BLOWFISH", r"blowfish|^bf\b"), ("CHACHA20", r"chacha"),
]
R2, R3, IR = "NIST SP 800-131A Rev. 2 (2019)", "NIST SP 800-131A Rev. 3 draft (2024)", "NIST IR 8547 (2026-10)"
QV = "quantum-vulnerable: deprecated after 2030, disallowed after 2035"
# Source text checked in the PDFs on 2026-12-08. Families with no row here report "not-assessed".
POLICY = {
    "MD5": ("disallowed", "not an approved hash function", f"{R2} Table 8 (not listed)"),
    "SHA1": ("deprecated", "disallowed for signature generation; disallowed in FIPS modules after 2030",
             f"{R2} Table 8; {IR} Table 8 note 4"),
    "SHA224": ("deprecated", "draft: disallowed after 2030", f"{R3} Sec. 10"),
    "SHA2": ("acceptable", "", f"{R2} Table 8"),
    "SHA3": ("acceptable", "", f"{R2} Table 8"),
    "AES": ("acceptable", "", f"{IR} Table 6"),
    "3DES": ("disallowed", "TDEA encryption disallowed after 2023", f"{R2} Table 1"),
    "DES": ("disallowed", "not an approved cipher", f"{R2} Table 1 (not listed)"),
    "RC4": ("disallowed", "not an approved cipher", f"{R2} Table 1 (not listed)"),
    "RC2": ("disallowed", "not an approved cipher", f"{R2} Table 1 (not listed)"),
    "BLOWFISH": ("disallowed", "not an approved cipher", f"{R2} Table 1 (not listed)"),
    "HMAC": ("acceptable", "key must be at least 112 bits", f"{R2} Table 9"),
    "RSA": ("quantum-vulnerable", f"{QV}; key < 2048 bits disallowed now", f"{IR} Tables 2, 4; {R2} Tables 2, 5"),
    "ECDSA": ("quantum-vulnerable", f"{QV}; curve < 224 bits disallowed now", f"{IR} Table 2; {R2} Table 2"),
    "EDDSA": ("quantum-vulnerable", QV, f"{IR} Table 2"),
    "ECDH": ("quantum-vulnerable", QV, f"{IR} Table 4"),
    "DH": ("quantum-vulnerable", QV, f"{IR} Table 4"),
    "DSA": ("quantum-vulnerable", "draft retires DSA signature generation", f"OMB M-26-15 App. A; {R3} Sec. 3"),
    "ML-DSA": ("pqc", "post-quantum signature (FIPS 204)", f"{IR} Table 3"),
    "SLH-DSA": ("pqc", "post-quantum signature (FIPS 205)", f"{IR} Table 3"),
    "ML-KEM": ("pqc", "post-quantum key establishment (FIPS 203)", f"{IR} Table 5"),
}

# Classical security strength (bits) and PQ security category, from parameters in the asset name or size.
# Sources read 2026-12-10: IR 8547 Tables 3, 5, 6, 8; SP 800-131A r3 draft Sec. 3 (RSA thresholds); ECC below.
HASH_STRENGTH = {"SHA1": ("<80", None), "SHA224": ("112", None), "256": ("128", 2), "384": ("192", 4), "512": ("256", 5)}
# SP 800-57 Part 1 Rev. 5 Table 2, ECC column (f = len(n)), read 2026-12-11.
ECC_STRENGTH = [(512, "256"), (384, "192"), (256, "128"), (224, "112")]
SP57 = "NIST SP 800-57 Part 1 Rev. 5 Table 2"
PQC_STRENGTH = {"44": ("128", 2), "65": ("192", 3), "87": ("256", 5), "512": ("128", 1), "768": ("192", 3), "1024": ("256", 5)}

def strength_of(family, name, size):
    low = (name or "").lower().replace("_", "-")
    if family == "RSA" and size:
        if size < 2048:
            return "<112", None, f"{R3} Sec. 3"
        return ("112", None, f"{R3} Sec. 3") if size < 3072 else (">=128", None, f"{R3} Sec. 3")
    if family in ("ECDSA", "ECDH"):
        m = re.search(r"(?:p-?|secp|prime|brainpoolp)(\d{3})", low)
        if m:
            f = int(m.group(1))
            return next((b for lim, b in ECC_STRENGTH if f >= lim), "<=80"), None, SP57
    if family == "AES":
        m = re.search(r"aes-?(?:[a-z]+-)?(128|192|256)\b|^a(128|192|256)(?:gcm|kw|cbc)", low) \
            or re.match(r"(128|192|256)$", str(size or ""))
        if m:
            bits = next(g for g in m.groups() if g)
            return bits, {"128": 1, "192": 3, "256": 5}[bits], f"{IR} Table 6"
    if family in ("SHA1", "SHA224"):
        bits, cat = HASH_STRENGTH[family]
        return bits, cat, f"{IR} Table 8 (collision)"
    if family in ("SHA2", "SHA3"):
        m = re.search(r"(256|384|512)", low)
        if m:
            bits, cat = HASH_STRENGTH[m.group(1)]
            return bits, cat, f"{IR} Table 8 (collision)"
    if family in ("ML-DSA", "ML-KEM"):
        m = re.search(r"(44|65|87|512|768|1024)\b", low)
        if m:
            bits, cat = PQC_STRENGTH[m.group(1)]
            return bits, cat, f"{IR} Table {3 if family == 'ML-DSA' else 5}"
    return None, None, None

def family_of(name):
    low = (name or "").lower().replace("_", "-")
    return next((fam for fam, rx in FAMILIES if re.search(rx, low)), None)

def assess(family, name, size):
    status, note, source = POLICY.get(family, ("not-assessed", "", ""))
    low = (name or "").lower()
    bits = strength_of(family, name, size)[0]
    if family == "RSA" and size and size < 2048 or family == "ECDSA" and size and size < 224 or bits == "<112" \
            or family in ("ECDSA", "ECDH") and bits == "<=80":
        return "disallowed", "key or curve gives less than 112-bit security", f"{R2} Table 2; {R3} Sec. 3"
    if re.search(r"(sha-?1|md5)-?with", low):
        return "disallowed", "signature uses SHA-1 or MD5", f"{R2} Table 8"
    if family == "AES" and "ecb" in low:
        return "deprecated", "ECB mode: draft disallows it for secret data", f"{R3} Sec. 2.2"
    return status, note, source

def flat_asset(c):
    cp = c.get("cryptoProperties", {})
    alg = cp.get("algorithmProperties", {})
    occ = c.get("evidence", {}).get("occurrences", [])
    psi = str(alg.get("parameterSetIdentifier") or "")
    size = cp.get("relatedCryptoMaterialProperties", {}).get("size") or (int(psi) if psi.isdigit() else None)
    family = alg.get("algorithmFamily") or family_of(c.get("name"))
    m = family == "RSA" and not size and re.search(r"rsa[\w-]*?(?<!\d)(1024|2048|3072|4096|8192)(?!\d)", (c.get("name") or "").lower())
    size = int(m.group(1)) if m else size
    status, note, source = assess(family, c.get("name"), size)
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
        "found_by": next((p["value"] for p in c.get("properties", []) if p.get("name") == FOUND_BY), None),
        "executed_by": next((p["value"] for p in c.get("properties", []) if p.get("name") == EXECUTED_BY), None),
    }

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
    args = ap.parse_args()
    repo, out = Path(args.repo), Path(args.out).resolve()
    legs = out / "legs"
    legs.mkdir(parents=True, exist_ok=True)

    components = opengrep_leg(repo, legs) + cipherscope_leg(repo, legs) + file_scan_leg(repo)
    status["file-scan"] = "ok"

    bom = merge(components, repo.name)
    (out / "cbom.cdx.json").write_text(json.dumps(bom, indent=2))
    assets = [flat_asset(c) for c in bom["components"]]
    result = {
        "input": {"repo": repo.name},
        "legs": status,
        "bom": "cbom.cdx.json",
        "summary": dict(Counter(a["type"] for a in assets)),
        "status": dict(Counter(a["status"] for a in assets)),
        "name_only_assets": sum(1 for a in assets if a["unconfirmed_locations"] and a["unconfirmed_locations"] == a["locations"]),
        "assets": assets,
    }
    (out / "cbom-result.json").write_text(json.dumps(result, indent=2))
    print(json.dumps({"legs": status, "summary": result["summary"], "status": result["status"],
                      "found_by": dict(Counter(a["found_by"] for a in assets))}))

if __name__ == "__main__":
    main()
