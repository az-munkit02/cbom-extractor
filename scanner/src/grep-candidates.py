import json, re, sys
from collections import Counter
from pathlib import Path
# Same skip rules as cbom-scan.py
SKIP = {".git", "node_modules", "test", "tests", "__tests__", "spec", "it"}
PAT = {
  ".py": r"hashlib\.(md5|sha1|sha224|sha256|sha384|sha512|new|blake2\w|pbkdf2_hmac|scrypt)\b|\bhmac\.new\(|\b(rsa|ec|ed25519|dsa|dh)\.generate_private_key|algorithms\.(AES|TripleDES|ChaCha20)|\bFernet\(|hashes\.(SHA\d+|MD5|SHA1)\(|padding\.(PSS|OAEP|PKCS1v15)|\b(RS|ES|PS|HS)(256|384|512)\b|make_password|PBKDF2|bcrypt|argon2|x509\.(CertificateBuilder|load_pem)|load_pem_private_key|get_random_bytes",
  ".go": r"\"crypto/[a-z0-9/]+\"|\b(md5|sha1|sha256|sha512|hmac|aes|rsa|ecdsa|ed25519|x509|tls)\.[A-Z]\w*\(|jwt\.SigningMethod\w+|bcrypt\.",
  ".rs": r"\b(Sha\d+|Md5|Hmac|Aes\d+\w*|RsaPrivateKey|SigningKey|rustls|ring::)\b",
  ".ts": r"crypto\.subtle\.\w+|createHash\(|createHmac\(|createCipheriv\(|generateKeyPair|\b(RS|ES|PS|HS)(256|384|512)\b|\"(SHA|AES|RSA|ECDSA)-?\w*\"",
  ".sh": r"\bopenssl\b|sha\d+sum|md5sum|htpasswd",
  ".java": r"(MessageDigest|Cipher|Mac|KeyPairGenerator|KeyGenerator|Signature|SecretKeyFactory|KeyFactory|KeyAgreement|SSLContext)\.getInstance\(|DigestUtils\.\w+\(|(BCrypt|Argon2|Pbkdf2|SCrypt)PasswordEncoder|SignatureAlgorithm\.\w+|Jwts\.SIG|Algorithm\.(HMAC|RSA|ECDSA)\w*\(|new SecretKeySpec\(",
  ".php": r"\b(md5|sha1|hash|hash_hmac|hash_pbkdf2|password_hash|crypt|openssl_\w+|sodium_crypto_\w+)\(|Crypt::\w+|Hash::make|\bbcrypt\(",
  ".cs": r"\b(MD5|SHA1|SHA256|SHA384|SHA512|HMACSHA\d+|Aes|RSA|ECDsa|ECDiffieHellman|TripleDES|DES|HashAlgorithm)\.(Create|HashData)\(|new (HMACSHA\d+|Rfc2898DeriveBytes|RSACryptoServiceProvider|AesGcm|AesCcm|X509Certificate2)\(|SecurityAlgorithms\.\w+|BCrypt\.|KeyDerivation\.Pbkdf2|Rfc2898DeriveBytes\.Pbkdf2",
  ".rb": r"OpenSSL::(Digest|Cipher|HMAC|PKey|X509)|Digest::(MD5|SHA1|SHA256|SHA384|SHA512)|BCrypt::|JWT\.(encode|decode)|MessageEncryptor|MessageVerifier|Argon2",
}
PAT[".tsx"] = PAT[".js"] = PAT[".ts"]
PAT[".kt"] = PAT[".java"]
root = Path(sys.argv[1]); hits = []
for p in root.rglob("*"):
    if p.suffix in PAT and p.is_file() and not SKIP.intersection(p.relative_to(root).parts):
        for n, line in enumerate(p.read_text(errors="ignore").splitlines(), 1):
            # A bare Go import names a package, not an algorithm in use.
            if re.fullmatch(r'\s*(import\s+)?(\w+\s+)?"crypto/[a-z0-9/]+"\s*', line):
                continue
            if re.search(PAT[p.suffix], line) and not line.lstrip().startswith(("#", "//")):
                hits.append({"loc": f"{p.relative_to(root)}:{n}", "ext": p.suffix, "line": line.strip()[:160]})
Path(sys.argv[2]).write_text(json.dumps(hits, indent=1))
print("candidate lines by ext:", dict(Counter(h["ext"] for h in hits)))
print("files:", len({h["loc"].rsplit(":",1)[0] for h in hits}))
