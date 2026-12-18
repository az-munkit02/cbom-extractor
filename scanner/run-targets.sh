#!/bin/sh
# Build the image, run it on each target repo, score against the target's ground truth.
# Usage: scanner/run-targets.sh [target ...]   (default: juice-shop webgoat dvwa)
set -e
root=$(cd "$(dirname "$0")/.." && pwd)
targets=${*:-"juice-shop webgoat dvwa"}
docker build -q --platform linux/amd64 -t cbom-extractor:dev "$root/scanner" >/dev/null

for t in $targets; do
  out="$root/output/$t"
  rm -rf "$out" && mkdir -p "$out"
  start=$(date +%s)
  docker run --rm --platform linux/amd64 --network none -v "$root/scanner/rules:/opt/cbom/rules:ro" -v "$root/target/$t/src:/src:ro" -v "$out:/out" cbom-extractor:dev
  echo "$t: $(( $(date +%s) - start ))s"
  python3 "$root/scanner/src/score-recall.py" "$root/target/$t/ground-truth.json" "$out/cbom-result.json" "$out/score.json"
done
