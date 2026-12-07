# TODO: cbom-extractor (Docker image, 3 targets)

- [x] Scaffold: target/, scanner/src/, document/, git + remote (not pushed)
- [x] Pick targets + pin commits: juice-shop (TS), webgoat (Java), dvwa (PHP)
- [ ] BLOCKED: free disk + start Docker
- [ ] Fetch targets (`target/fetch-targets.sh`)
- [ ] Ground truth per target: `target/<name>/ground-truth.json` (file:line of each crypto asset)
- [ ] scanner/Dockerfile: cdxgen `cbom` binary + trivy + file scan, entry `scanner/src/cbom-scan.py`
- [ ] Output: `cbom-result.json` + `cbom.cdx.json` per target in output/
- [ ] Score recall per target vs ground truth; add Opengrep rules only for the gaps
- [ ] Report: document/report.md
- [ ] Ask user before first push (repo is PUBLIC)
