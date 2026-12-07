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
