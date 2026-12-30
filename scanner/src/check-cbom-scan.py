#!/usr/bin/env python3
"""Self-check for cbom-scan.py: family mapping, NIST status, rule tests end to end. Run: python3 scanner/src/check-cbom-scan.py"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

os.environ.setdefault("CBOM_RULES", str(Path(__file__).parents[1] / "rules/crypto-asset"))
spec = importlib.util.spec_from_file_location("cs", Path(__file__).with_name("cbom-scan.py"))
cs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cs)
cov_spec = importlib.util.spec_from_file_location("cov", Path(__file__).with_name("cipherscope-coverage.py"))
cov = importlib.util.module_from_spec(cov_spec)
cov_spec.loader.exec_module(cov)
leak = re.findall(r"NIST|SP 800|IR 8547|OMB|\b(?:disallowed|deprecated|acceptable|quantum-vulnerable)\b",
                  Path(cs.__file__).read_text())
assert not leak, (f"policy text in cbom-scan.py: {sorted(set(leak))}. Fix: move it to scanner/rules/policy.json (cbom-rules), "
                  "so a policy change touches only that file")
cases = {"sha256": "SHA2", "SHA-1": "SHA1", "sha1WithRSAEncryption": "RSA", "ecPublicKey": "ECDSA", "ES256": "ECDSA",
         "RS256": "RSA", "PS512": "RSA", "HS256": "HMAC", "ecdsa-with-SHA384": "ECDSA", "ed25519": "EDDSA", "x25519": "ECDH",
         "dsa": "DSA", "mldsa44": "ML-DSA", "ML-KEM-768": "ML-KEM", "SLH-DSA-SHA2-128s": "SLH-DSA", "password_hash": "BCRYPT",
         "AES128-GCM": "AES", "aes/ecb/pkcs5padding": "AES", "DESede": "3DES", "des": "DES", "md5": "MD5", "sha3-256": "SHA3", "SHA384": "SHA2", "sha3_512": "SHA3", "SHA3": "SHA3", "sha-3": "SHA3", "sha3-224": "SHA224", "RC4Drop": "RC4", "sha3_224": "SHA224", "SHA3_224": "SHA224", "SHA3_256": "SHA3", "P256-KeyAgreement": "ECDH", "ECDH-P384": "ECDH", "ECDSA-P521": "ECDSA", "HKDF": "HKDF", "HKDF-sha256": "HKDF", "sha384": "SHA2", "sha3withrsa": "RSA", "EC-P-256": "ECDSA",
         "SHA-224": "SHA224", "hmacsha1": "HMAC", "EC-256 private-key": "ECDSA", "argon2id": "ARGON2"}
# Cloud KMS enum spellings (AWS, GCP, Azure Go SDK, Vault transit).
cases |= {"SM4/GCM/NoPadding": "SM4", "SM4": "SM4", "SHA1PRNG": None}
cases |= {"EccNistP256": "ECDSA", "ECC_SECG_P256K1": "ECDSA", "ECC_NIST_EDWARDS25519": "EDDSA", "RsassaPssSha256": "RSA",
          "ECDSA_SHA_384": "ECDSA", "ML_KEM_768": "ML-KEM", "MlDsa65": "ML-DSA", "EC_SIGN_P384_SHA384": "ECDSA",
          "EC_SIGN_ED25519": "EDDSA", "PQ_SIGN_ML_DSA_65": "ML-DSA", "A256GCM": "AES", "RSAOAEP256": "RSA",
          "HMAC_SHA_256": "HMAC", "aes256-gcm96": "AES", "ECHSM": "ECDSA", "des_cbc": "DES"}
# Python rule names (2026-12-15): password hashes win over HMAC and SHA inside the name.
cases |= {"PBKDF2-HMAC-sha256": "PBKDF2", "PBKDF2WithHmacSHA256": "PBKDF2", "bcrypt-SHA256": "BCRYPT", "DH-2048": "DH",
          "DES3-MODE_CBC": "3DES", "BrainpoolP256R1": "ECDSA", "AES-128-CBC (Fernet)": "AES", "ECC-P-256": "ECDSA",
          "HMAC-SHA1 (itsdangerous default)": "HMAC", "TripleDES-CBC": "3DES", "ES256K": "ECDSA", "ECDH-ES": "ECDH",
          "RSA-OAEP-256": "RSA", "RSA1_5": "RSA", "A128CBC-HS256": "AES", "EdDSA": "EDDSA"}
# C rule names (2026-12-15).
cases |= {"aes_256_gcm": "AES", "des_ede3_cbc": "3DES", "des_cbc": "DES", "bf_cbc": "BLOWFISH", "BF": "BLOWFISH",
          "X9_62_prime256v1": "ECDSA", "EC": "ECDSA", "EC-P-521": "ECDSA", "ml_kem_768": "ML-KEM", "SHA256-crypt": "SHA2",
          "ARCFOUR": "RC4", "DES_ede3": "3DES", "chachapoly": "CHACHA20", "AES256": "AES", "RSA_PSS": "RSA",
          "curve448": "ECDH", "DSS_SIGN": "DSA", "dilithium": "ML-DSA", "Kyber": "ML-KEM", "DH_EPHEM": "DH", "SHA_256": "SHA2", "Md5": "MD5",
          "P-224": "ECDSA", "ECDH-P256": "ECDH", "kyber-768": "ML-KEM", "mldsa-65": "ML-DSA", "Dilithium3": "ML-DSA",
          "SLH-DSA-SHA2-128s": "SLH-DSA", "X25519MLKEM768": "ML-KEM", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": "RSA", "ECDSAWithSHA384": "ECDSA",
          "RSASHA2256": "RSA", "ED25519": "EDDSA", "ECDH_ES_A256KW": "ECDH", "A256CBC_HS512": "AES", "Keccak-256": "SHA3", "SHA-512/256": "SHA2"}
cs.run("missing-tool", ["cbom-no-such-tool"], Path(os.devnull))
assert cs.status["missing-tool"] == "not installed", cs.status
opengrep_cmd = Path(cs.__file__).read_text().split("def opengrep_leg", 1)[1].split("def ", 1)[0]
assert "--no-git-ignore" in opengrep_cmd, "opengrep must not follow .gitignore: the image has no git, so a local run must match it"
cs.POLICY_DATE = "2026-12-16"
bad = {k: (cs.family_of(k), v) for k, v in cases.items() if cs.family_of(k) != v}
assert not bad, bad
# CycloneDX 1.7 schema, cryptoProperties.algorithmProperties.primitive (read 2026-12-29).
CYCLONEDX_PRIMITIVES = {"drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem",
                        "ae", "combiner", "key-wrap", "other", "unknown"}
families = {f for f, _ in cs.FAMILIES}
assert families == set(cs.FAMILY_PRIMITIVES) and set(cs.FAMILY_PRIMITIVES.values()) <= CYCLONEDX_PRIMITIVES, (
    f"no primitive: {sorted(families - set(cs.FAMILY_PRIMITIVES))}, no family: {sorted(set(cs.FAMILY_PRIMITIVES) - families)}, "
    f"not CycloneDX: {sorted(set(cs.FAMILY_PRIMITIVES.values()) - CYCLONEDX_PRIMITIVES)}. Fix: give each FAMILIES family one CycloneDX primitive in FAMILY_PRIMITIVES")
primitives = {"PBKDF2-HMAC-sha256": "kdf", "HKDF-SHA256": "kdf", "ML-KEM-768": "kem", "ML-DSA-65": "signature", "EC-P-256": "signature",
              "DH-2048": "key-agree", "RS256": "signature", "RSA-PSS": "signature", "RSA-OAEP-256": "pke", "HmacSHA256": "mac",
              "SHAKE256": "xof", "Camellia": "block-cipher", "md4": "hash", "SHA1PRNG": "drbg", "SM4/GCM/NoPadding": "block-cipher"}
bad = {k: (cs.primitive_of(k), v) for k, v in primitives.items() if cs.primitive_of(k) != v}
assert not bad, f"{bad}. Fix: the CBOM primitive follows the family (FAMILY_PRIMITIVES); PRIMITIVES is only for names with no family"
UNCLASSIFIED = {"XSalsa20-Poly1305", "Salsa20", "Poly1305", "tea", "OFB", "BN256", "MD4", "RIPEMD160", "SHAKE256",
                "BLAKE2b", "BLAKE2b-256", "BLAKE2s", "BLAKE2s-256", "BLAKE3", "Rabbit", "CAST5", "SipHash-2-4", "aegis128l", "aegis256",
                "Blake2b512", "falcon512",
                "blake2b", "blake2s", "CAST5-MODE_CBC", "Camellia", "IDEA", "SEED", "SM3", "SHA1PRNG", "Falcon-512", "Falcon-1024",
                "KBKDFCMAC", "X963KDF", "ConcatKDFHash", "AEGIS-128L", "AEGIS-256"}
rule_tests = [t for t in (Path(__file__).parents[1] / "rules/crypto-asset").rglob("detect-*.*") if t.suffix != ".yaml"]
messages = {m.strip() for t in rule_tests for line in t.read_text().splitlines()
            if (x := cov.TEST_LINE.match(line)) for m in x.group("msg").split(",")}
unmapped = {m for m in messages if cs.family_of(m) is None}
assert unmapped <= UNCLASSIFIED, (f"rule test messages with no family: {sorted(unmapped - UNCLASSIFIED)}. "
                                  "Fix: add a FAMILIES entry in cbom-scan.py, or add the name to UNCLASSIFIED if it has no family yet")
assert UNCLASSIFIED <= unmapped, f"{sorted(UNCLASSIFIED - unmapped)} now have a family or no rule test. Fix: remove them from UNCLASSIFIED"
assert cs.assess("RSA", "RSA-1024 private-key", 1024)[0] == "disallowed"
assert cs.assess("RSA", "X.509 certificate (sha1WithRSAEncryption)", None)[0] == "disallowed"
assert cs.assess("AES", "aes/ecb/pkcs5padding", None)[0] == "deprecated"
assert cs.assess("RSA", "rsaSignatureMessagePKCS1v15SHA1", None)[0] == "disallowed"
assert cs.assess("ECDSA", "ecdsaSignatureDigestX962SHA1", None)[0] == "disallowed"
assert cs.assess("RSA", "rsaSignatureMessagePKCS1v15SHA256", None)[0] != "disallowed"
assert cs.assess("RSA", "rsaEncryptionOAEPSHA1", None)[0] != "disallowed"
assert cs.assess("ML-DSA", "mldsa44", None)[0] == "pqc"
strength = {("RSA", "RSA-1024", 1024): "<112", ("RSA", "RSA-2048", 2048): "112", ("RSA", "RSA-4096", 4096): ">=128",
            ("ECDSA", "ECDSA-P-256", None): "128", ("ECDSA", "secp384r1", None): "192", ("AES", "AES-GCM-256", 256): "256",
            ("AES", "aes-128-cbc", None): "128", ("SHA2", "SHA-256", None): "128", ("SHA1", "sha1", None): "<80",
            ("ML-DSA", "ML-DSA-65", None): "192", ("ML-KEM", "ML-KEM-768", None): "192", ("MD5", "md5", None): None}
strength |= {("ECDSA", "EC_SIGN_P384_SHA384", None): "192", ("AES", "AES_256_GCM", None): "256", ("AES", "A128GCM", None): "128",
             ("AES", "aes256-gcm96", None): "256", ("ECDSA", "EccNistP521", None): "256", ("ECDSA", "secp192r1", None): "<=80", ("ML-DSA", "PQ_SIGN_ML_DSA_44", None): "128", ("ML-KEM", "ML_KEM_1024", None): "256"}
bad = {k: (cs.strength_of(*k)[0], v) for k, v in strength.items() if cs.strength_of(*k)[0] != v}
for name, size in {"RSA_SIGN_PKCS1_2048_SHA256": 2048, "Rsa3072": 3072, "RSA_DECRYPT_OAEP_4096_SHA1": 4096, "RSAOAEP256": None}.items():
    got = cs.flat_asset({"name": name, "cryptoProperties": {"assetType": "algorithm"}})["size"]
    assert got == size, (name, got)
assert not bad, bad
assert cs.assess("ECDSA", "ECDSA-P-192", None)[0] == "disallowed"
assert cs.assess("RSA", "RSA-2048", 2048)[0] == "quantum-vulnerable"
for day, want in {"2030-12-31": "quantum-vulnerable", "2031-01-01": "deprecated", "2035-12-31": "deprecated", "2036-01-01": "disallowed"}.items():
    cs.POLICY_DATE = day
    got = {f: cs.assess(f, n, None)[0] for f, n in (("ECDSA", "ECDSA-P-256"), ("RSA", "RSA-3072"), ("EDDSA", "Ed25519"), ("ECDH", "X25519"), ("DH", "DH"))}
    assert set(got.values()) == {want}, (day, got)
cs.POLICY_DATE = "2031-01-01"
after_2030 = {f: cs.assess(f, n, s)[0] for f, n, s in (("SHA1", "sha1", None), ("SHA224", "SHA-224", None), ("SHA2", "SHA-256", None),
                                                        ("ML-KEM", "ML-KEM-768", None), ("RSA", "RSA-1024", 1024), ("AES", "aes/ecb/pkcs5padding", None))}
assert after_2030 == {"SHA1": "disallowed", "SHA224": "disallowed", "SHA2": "acceptable", "ML-KEM": "pqc", "RSA": "disallowed", "AES": "deprecated"}, after_2030
cs.POLICY_DATE = "2026-12-16"
results = [{"check_id": "x.django-make-password", "path": "a/views.py", "extra": {"message": "PBKDF2-SHA256 (Django default)"}},
           {"check_id": "x.django-password-hashers", "path": "a/settings/test.py", "extra": {"message": "django.contrib.auth.hashers.MD5PasswordHasher"}},
           {"check_id": "x.django-password-hashers", "path": "a/settings/base.py", "extra": {"message": "my.app.CustomHasher"}}]
cs.django_hashers(results)
assert [r["extra"]["message"] for r in results] == ["CustomHasher"] * 3, results
print("ok")
cs.RULES = str(Path(__file__).parents[1] / "rules/crypto-asset")
with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    (tmp / "a.py").write_text("import hashlib\nX = 'sha256'\n")
    (tmp / "b.py").write_text("X = 'sha256'\n")
    (tmp / "c.sh").write_text("X=sha256\n")
    check = cs.crypto_import_check(tmp)
    assert (check("a.py"), check("b.py"), check("c.sh")) == (True, False, True)
print("ok gate")
# Library defaults (2026-12-18): the locked version of the library decides the algorithm behind its default.
LOCKS = [
    ("package-lock.json", json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/crypto-js": {"version": "4.1.1"}}}), "4.1.1"),
    ("npm-shrinkwrap.json", json.dumps({"lockfileVersion": 1, "dependencies": {"crypto-js": {"version": "3.1.9-1"}}}), "3.1.9-1"),
    ("yarn.lock", 'crypto-js@^4.1.1:\n  version "4.1.1"\n', "4.1.1"),
    ("yarn.lock", 'crypto-js-extra@^9.0.0:\n  version "9.0.0"\n\n"crypto-js@npm:^4.2.0":\n  version: 4.2.0\n', "4.2.0"),
    ("pnpm-lock.yaml", "importers:\n  .:\n    dependencies:\n      crypto-js:\n        specifier: ^3.3.0\n        version: 3.3.0\n", "3.3.0"),
    ("pnpm-lock.yaml", "dependencies:\n  crypto-js: 4.1.1\n", "4.1.1"),
    ("package.json", json.dumps({"dependencies": {"crypto-js": "^3.1.8"}}), "3.1.8"),
]
WHERE = {"package.json": "package.json ^3.1.8, no lockfile"}
for name, text, version in LOCKS:
    with tempfile.TemporaryDirectory() as tmp:
        (Path(tmp) / name).write_text(text)
        (Path(tmp) / "src").mkdir()
        got = cs.package_version(Path(tmp), "src/a.js", "crypto-js")
        want = (version, WHERE.get(name, name))
        assert got == want, f"{name} {text!r}: got {got}, want {want}"
with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    (tmp / "package-lock.json").write_text(LOCKS[0][1])
    (tmp / "app").mkdir()
    (tmp / "app/package.json").write_text(json.dumps({"dependencies": {"crypto-js": "^4.2.0"}}))
    assert cs.package_version(tmp, "app/x.js", "crypto-js") == ("4.1.1", "package-lock.json"), "a lockfile beats a package.json range"
    (tmp / "app/yarn.lock").write_text(LOCKS[3][1])
    assert cs.package_version(tmp, "app/x.js", "crypto-js") == ("4.2.0", "app/yarn.lock"), "the nearest lockfile wins"
    assert cs.package_version(tmp, "x.js", "left-pad") == (None, None)
assert cs.library_default("crypto-js-pbkdf2-default", "4.1.1")["advisory"] == "GHSA-xwcq-pm8m-c4vf"
assert cs.library_default("crypto-js-pbkdf2-default", "4.2.0")["name"] == "PBKDF2-SHA256"
assert "advisory" not in cs.library_default("crypto-js-pbkdf2-default", "4.10.0")
assert cs.library_default("crypto-js-pbkdf2-default", None) is None
assert cs.library_default("node-crypto-pbkdf2", "4.1.1") is None
assert cs.library_default("jsonwebtoken-sign-default", None)["name"] == "HMAC-SHA256 (jsonwebtoken default HS256)", "one version entry needs no version"
assert all(cs.family_of(x["name"]) for v in cs.LIBRARY_DEFAULTS.values() for x in v["versions"]), "a library-defaults name has no family in FAMILIES"
print("ok library versions")
image = re.search(r"ARG OPENGREP_VERSION=v(\S+)", Path(__file__).parents[1].joinpath("Dockerfile").read_text()).group(1)
local = subprocess.run(["opengrep", "--version"], capture_output=True, text=True).stdout.strip()
assert local == image, f"opengrep on PATH is {local}, the image uses {image}. Fix: put opengrep {image} first on PATH, so this check proves what the image runs"
assert shutil.which("cipherscope"), ("cipherscope is not on PATH, so the CBOM tests skip what cipherscope adds. Fix: run this check in the image: "
                                     "docker run --rm -v \"$PWD\":/work:ro -w /work -e CBOM_RULES=/work/scanner/rules/crypto-asset "
                                     "--entrypoint python3 cbom-extractor:dev -I -B scanner/src/check-cbom-scan.py")
with tempfile.TemporaryDirectory() as tmp:
    subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("cbom-scan.py")), "--repo", cs.RULES, "-o", tmp],
                   check=True, capture_output=True)
    res = json.loads((Path(tmp) / "cbom-result.json").read_text())
found = {loc for a in res["assets"] for loc in a["locations"]}
want = []
for t in sorted(Path(cs.RULES).rglob("detect-*.*")):
    lines = t.read_text().splitlines() if t.suffix != ".yaml" else []
    for n, line in enumerate(lines, 1):
        if re.search(r"(?<!todo)ruleid:", line):
            tgt = next(i for i in range(n + 1, len(lines) + 1) if not re.match(r"\s*(//|#|--|%|/\*)", lines[i - 1]))
            want.append(f"{t.relative_to(cs.RULES)}:{tgt}")
missing = [w for w in want if w not in found]
assert want and not missing, (f"{len(missing)} rule test lines give no CBOM asset when cbom-scan.py scans {cs.RULES}: {missing[:10]}. "
                              "Fix: opengrep must be on PATH and load every rule (read legs/opengrep.log of that scan); "
                              "if opengrep finds the line, cbom-scan.py post-processing drops it")
print("ok rule tests reach the CBOM", len(want))
with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as out:
    repo = Path(repo)
    call = 'const cryptoJs = require("crypto-js");\ncryptoJs.PBKDF2(p, s, { keySize: 8 });\n'
    (repo / "package-lock.json").write_text(json.dumps({"lockfileVersion": 3, "packages": {
        "node_modules/crypto-js": {"version": "4.1.1"}, "node_modules/jsonwebtoken": {"version": "9.0.2"}}}))
    (repo / "jwt.js").write_text('const jwt = require("jsonwebtoken");\njwt.sign(p, s);\n')
    (repo / "A.java").write_text('import javax.crypto.Cipher;\nclass A {\n  Cipher c() throws Exception { return Cipher.getInstance("AES"); }\n}\n')
    (repo / "c.py").write_text("from itsdangerous import URLSafeTimedSerializer\ns = URLSafeTimedSerializer(key)\n")
    (repo / "a.js").write_text(call)
    (repo / "d.py").write_text("def track_command[F: Callable[..., Any]](name: str) -> Callable[[F], F]:\n    return name\n")
    (repo / "new").mkdir()
    (repo / "new/yarn.lock").write_text(LOCKS[3][1])
    (repo / "new/b.js").write_text(call)
    subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("cbom-scan.py")), "--repo", str(repo), "-o", out],
                   check=True, capture_output=True)
    scan = json.loads((Path(out) / "cbom-result.json").read_text())
    assets = scan["assets"]
    got = {(a["name"], tuple(a["locations"]), a["dependency"], a["advisory"]) for a in assets}
assert got == {("PBKDF2-SHA1", ("a.js:2",), "crypto-js@4.1.1 (package-lock.json)", "GHSA-xwcq-pm8m-c4vf"),
               ("PBKDF2-SHA256", ("new/b.js:2",), "crypto-js@4.2.0 (new/yarn.lock)", None),
               ("HMAC-SHA256 (jsonwebtoken default HS256)", ("jwt.js:2",), "jsonwebtoken@9.0.2 (package-lock.json)", None),
               ("AES-ECB-PKCS5Padding (SunJCE default)", ("A.java:3",), "SunJCE", None),
               ("HMAC-SHA1 (itsdangerous default)", ("c.py:2",), "itsdangerous", None)}, (
    f"{got}. A default rule names the algorithm, and the plain literal rule must not add a second asset on its line")
assert {a["name"]: a["status"] for a in assets}["AES-ECB-PKCS5Padding (SunJCE default)"] == "deprecated"
print("ok library defaults reach the CBOM")
with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as out:
    (Path(out) / "legs").mkdir()
    (Path(out) / "legs/opengrep.json").write_text(json.dumps({"results": [
        {"check_id": "x.python-hashlib", "path": "old.py", "start": {"line": 7}, "extra": {"message": "MD5"}}], "errors": []}))
    (Path(out) / "legs/cipherscope.jsonl").write_text(json.dumps({"assetType": "algorithm", "path": "old.c", "identifier": "MD5", "evidence": {"line": 3}}))
    subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("cbom-scan.py")), "--repo", repo, "-o", out],
                   env={"CBOM_RULES": cs.RULES, "PATH": ""}, check=True, capture_output=True)
    again = json.loads((Path(out) / "cbom-result.json").read_text())
assert again["assets"] == [] and set(again["legs"].values()) == {"not installed"}, (
    f"assets {[a['locations'] for a in again['assets']]}, legs {again['legs']}: a scan whose scanners did not run reports findings "
    "from an earlier scan into the same folder. Fix: cbom-scan.py must remove the earlier scanner output before the scanners run")
print("ok a second scan into one folder shows only its own findings")
with tempfile.TemporaryDirectory() as repo, tempfile.TemporaryDirectory() as out:
    for d in ("tests", "node_modules/x"):
        (Path(repo) / d).mkdir(parents=True)
        (Path(repo) / d / "t.py").write_text('import hashlib\nhashlib.md5(b"x")\n')
    subprocess.run([sys.executable, "-I", "-B", str(Path(__file__).with_name("cbom-scan.py")), "--repo", repo, "-o", out],
                   check=True, capture_output=True)
    found = {loc for a in json.loads((Path(out) / "cbom-result.json").read_text())["assets"] for loc in a["locations"]}
assert {"tests/t.py:2", "node_modules/x/t.py:2"} <= found, (
    f"locations {sorted(found)}. Decision 2026-12-30: the CBOM shows every finding that a scanner reports, also in test folders. "
    "Fix: cbom-scan.py must not add --exclude or a path filter; only the defaults of the scanners themselves skip files")
print("ok findings in test folders reach the CBOM")
assert {"file": "d.py", "reason": "parse error"} in scan.get("skipped_files", []), (
    f"skipped_files {scan.get('skipped_files')} does not list d.py, which opengrep 2.1.0 cannot parse (Python 3.12 generic function, PEP 695). "
    "Fix: cbom-scan.py must copy every file in the opengrep errors into skipped_files")
errors = [{"type": "Timeout", "path": "big.swift", "message": ""},
          {"type": "Other syntax error", "path": "./slow.ts", "message": "Other syntax error at line slow.ts:1:\n Memprof_limits.Limit_reached: token set"},
          {"type": ["PartialParsing", [{"file": "p.py"}]], "path": "p.py", "message": "Syntax error"},
          {"type": "Timeout", "path": "p.py", "message": ""}]
assert cs.skipped_files(errors) == [{"file": "big.swift", "reason": "timeout"}, {"file": "p.py", "reason": "timeout"}, {"file": "slow.ts", "reason": "timeout"}], (
    "opengrep reports a per file time limit as Timeout, or as a syntax error with Memprof_limits.Limit_reached (Time_limit.ml sets the token). "
    "Fix: skipped_files must give reason timeout for both, and timeout wins over parse error for one file")
first = {"results": [{"path": "a.js", "check_id": "x"}, {"path": "b.js", "check_id": "y"}],
         "errors": [{"type": "Timeout", "path": "a.js"}, {"type": "PartialParsing", "path": "c.py"}]}
retry = {"results": [{"path": "a.js", "check_id": "x"}, {"path": "a.js", "check_id": "z"}], "errors": []}
merged = cs.merge_retry(first, retry, ["a.js"])
assert merged["results"] == [{"path": "b.js", "check_id": "y"}, {"path": "a.js", "check_id": "x"}, {"path": "a.js", "check_id": "z"}] \
    and merged["errors"] == [{"type": "PartialParsing", "path": "c.py"}], (
    f"{merged}. Fix: merge_retry must replace the first scan's results and errors of a retried file with the retry scan's, and keep the other files")
print("ok skipped files reach the result")

CIPHERSCOPE_COVERED_MIN = 445
covered = sum(bool(r["covered_by"]) for r in cov.coverage(cov.RULES / "third_party/cipherscope-patterns.toml"))
assert covered >= CIPHERSCOPE_COVERED_MIN, (f"rule tests prove {covered} cipherscope entries, fewer than {CIPHERSCOPE_COVERED_MIN}. "
                                            "Fix: restore the rule test that proved the lost entry (cipherscope-coverage.py -o lists them)")
assert covered == CIPHERSCOPE_COVERED_MIN, f"rule tests now prove {covered} cipherscope entries. Fix: raise CIPHERSCOPE_COVERED_MIN to {covered}"
print("ok cipherscope coverage", covered)
