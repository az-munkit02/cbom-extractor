#!/bin/sh
# Commits are pinned so the ground truth files stay valid.
set -e
cd "$(dirname "$0")"

fetch() {
  [ -d "$1/src/.git" ] && return
  mkdir -p "$1"
  git init -q "$1/src"
  git -C "$1/src" fetch -q --depth 1 "$2" "$3"
  git -C "$1/src" checkout -q FETCH_HEAD
}

fetch juice-shop https://github.com/juice-shop/juice-shop.git 3b178fd07b9f754c9d444d818448cfe58168943f
fetch webgoat https://github.com/WebGoat/WebGoat.git 6c00fcab623d2212f28d618b4c9c66edfc6ae83f
fetch dvwa https://github.com/digininja/DVWA.git 502ac150ce37c20ca6e04cab7c5ca959f315f2d0
fetch authentik https://github.com/goauthentik/authentik.git e57aa95c127ec08b1e0b37875dee181d322e7762

# Random real-world apps for the multi-tool test (2026-12-10). No ground truth: scored with grep candidates.
fetch outline https://github.com/outline/outline.git 5666e92d08282d2f5bd82e3d7d97ff7ed8192a00
fetch saleor https://github.com/saleor/saleor.git a500e153ff548eb7e197acbbce59a3aa42a86621
fetch dependency-track https://github.com/DependencyTrack/dependency-track.git 61b954dcbc47ec5dd844fc0d229eb380c836b235
fetch caddy https://github.com/caddyserver/caddy.git 23ef0d17ecbf79da414e48e2918886d4d1356d34
fetch bookstack https://github.com/BookStackApp/BookStack.git 78bfcd89f49e1ea68be8c8332e8fe6441865f785
fetch bitwarden-server https://github.com/bitwarden/server.git 5bc44db19c07192a705c699a7a1dd28cd78e0e45
fetch vaultwarden https://github.com/dani-garcia/vaultwarden.git fa328d043ee10c5c792dd7e54b90d1ce0e0e3ff3
fetch mastodon https://github.com/mastodon/mastodon.git 0de93163c80dbf94627cd8fcca8c02b5e618207c

# Repos that use cloud KMS / Vault transit (2026-12-11).
fetch sops https://github.com/getsops/sops.git 23ce5efa7f641259f5f81113f0caa5398f73000c
fetch sigstore https://github.com/sigstore/sigstore.git 7ad6530c37d9ee23993421420cbcca659ecc9d45

# C and C++ targets for the cipherscope absorption (2026-12-15).
fetch curl https://github.com/curl/curl.git bd5fb7f1ec1070bccaddfd3bc0c08cbb2ce38d74
fetch keepassxc https://github.com/keepassxreboot/keepassxc.git 2bc4c186808a877226d3ec5bc1ed247d0dccc70e

# Go targets for the cipherscope absorption (2026-12-16).
fetch step-ca https://github.com/smallstep/certificates.git ea547ee168211a4ec2bd44c647313ba9414c7295
fetch age https://github.com/FiloSottile/age.git 27282b6f4feedd127d810e21e119d1ca61fcbadb
# Rust targets for the Rust rules (2026-12-16).
fetch rage https://github.com/str4d/rage.git 39ca692d9aa5d1b58cde5ac4786115fbf1a884f6
fetch atuin https://github.com/atuinsh/atuin.git 2175046fa7b4d12e694bd201c10b614f3e2de741
fetch kanidm https://github.com/kanidm/kanidm.git b189bcf9a40a5a76a338b23b9a9f47ad0b21c809

# Swift, Kotlin and PHP targets to measure cipherscope where cbom-rules has no language rules (2026-12-17).
fetch keepassium https://github.com/keepassium/KeePassium.git ffd930d6836fe449b0a9569e12f9eaccbd7db8bf
fetch keepassdx https://github.com/Kunzisoft/KeePassDX.git 0d061d3c393ee4f67d32e36b0ca7fb219a3f725a
fetch roundcube https://github.com/roundcube/roundcubemail.git f32452c55f224876357f76abd1a1c8c446003919

# Real apps that use crypto-js, to check the JavaScript rules on real code (2026-12-17). Answer key: output/crypto-js-targets-2026-12-17/expected.json
fetch buster https://github.com/dessant/buster.git b445e435f2c9c95d7c8c680d647c97a2dde8aa05
fetch go-view https://github.com/dromara/go-view.git 7d88704d9c18fa8c11459fbf7a8b2fca5c4baea8

# Real Kotlin code that uses korlibs crypto (Krypto), to check the Kotlin rules (2026-12-17). Answer key: output/kotlin-rules-2026-12-17/expected.json
fetch halcyon https://github.com/tigase/halcyon.git c47b65c0ca7fb426f6db810322e993a8dc9968db
fetch spotify-web-api-kotlin https://github.com/adamint/spotify-web-api-kotlin.git 7fffec5768e2a7d9fe16029240f39704178dad07
