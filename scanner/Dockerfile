FROM debian:bookworm-slim

ARG TARGETARCH

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 openssl ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

ARG OPENGREP_VERSION=v2.1.0
# Digests from the GitHub release API (asset "digest" field) for v2.1.0.
RUN set -e; case "$TARGETARCH" in \
      arm64) f=opengrep_linux_aarch64; sum=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092;; \
      amd64) f=opengrep_linux_x86; sum=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974;; \
    esac; \
    curl -fsSLo /usr/local/bin/opengrep https://github.com/opengrep/opengrep/releases/download/${OPENGREP_VERSION}/$f; \
    echo "$sum  /usr/local/bin/opengrep" | sha256sum -c -; chmod +x /usr/local/bin/opengrep

ARG CIPHERSCOPE_VERSION=v0.3.0
# Upstream ships linux x86_64 only, so build this image with --platform linux/amd64.
# Digest from the GitHub release API (asset "digest" field) for v0.3.0.
RUN set -e; [ "$TARGETARCH" = amd64 ] || { echo "cipherscope has no linux-$TARGETARCH release: use --platform linux/amd64" >&2; exit 1; }; \
    f=cipherscope-${CIPHERSCOPE_VERSION}-x86_64-unknown-linux-gnu.tar.gz; \
    cd /tmp; curl -fsSLO https://github.com/script3r/cipherscope/releases/download/${CIPHERSCOPE_VERSION}/$f; \
    echo "b4c1b622e273729c76cc83cbf4df4e756d7bf8563bfb08cb9973082e296b4660  $f" | sha256sum -c -; \
    tar -xzf $f -C /usr/local/bin cipherscope; rm $f

RUN useradd -m -u 10001 scanner
COPY rules /opt/cbom/rules
COPY THIRD_PARTY_NOTICES.md /opt/cbom/
COPY src/cbom-scan.py /usr/local/bin/cbom-scan
USER 10001
ENV HOME=/tmp
ENTRYPOINT ["python3", "/usr/local/bin/cbom-scan"]
