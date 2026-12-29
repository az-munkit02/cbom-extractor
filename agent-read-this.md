# Agent: read this to build and run the CBOM extractor

You are a code agent. A user wants to scan one source code repo with this tool. Follow these steps in order. Do not skip the questions in step 1.

The tool reads source code and writes a CBOM (Cryptography Bill of Materials): each crypto algorithm that the code uses, the file and line, and a status from NIST data (for example `acceptable`, `deprecated`, `disallowed`, `quantum-vulnerable`).

Run all commands from the root of this repo (the folder that holds this file).

The rules are in a git submodule. The best way to get this repo is `git clone --recurse-submodules https://github.com/az-munkit02/cbom-extractor.git`. If the user cloned without `--recurse-submodules`, step 2 fixes it.

## 1. Ask the user two questions

Ask both questions before you build or run anything. Do not guess the answers.

1. "Which repo do you want to scan? Give the full path to the folder on this machine."
2. "Where do you want the results? Give the full path to a folder. I will create it if it does not exist."

Then check the answers:

- The repo path must be a folder that exists. If not, tell the user and ask again.
- If the output folder exists and is not empty, tell the user that the scan overwrites `cbom-result.json`, `cbom.cdx.json` and `legs/` in it, and ask if that is OK or if they want a new folder.
- Use absolute paths. Expand `~` yourself.

Optional: if the user asks for the status on a date other than today, use `--policy-date YYYY-MM-DD` in step 4.

In the commands below, `TARGET_REPO` is answer 1 and `OUT_DIR` is answer 2.

## 2. Check the machine

Run these and stop with a clear message if one fails:

```bash
docker info > /dev/null && echo "docker ok"
test -f scanner/rules/policy.json && echo "rules ok"
```

- `docker info` fails: Docker is not installed or not running. Ask the user to start Docker.
- `rules ok` is missing: the rules submodule is empty. Run `git submodule update --init --recursive` (this needs access to github.com), then check again.

## 3. Build the image

```bash
docker build --platform linux/amd64 -t cbom-extractor scanner
```

- The build needs internet. It downloads Debian packages, opengrep v2.1.0 and cipherscope v0.3.0 from GitHub, and checks their sha256.
- Always use `--platform linux/amd64`. cipherscope has a linux x86_64 release only. On an ARM machine (for example Apple Silicon), Docker runs the image with emulation. This is slower but it works.
- The image is about 410 MB.
- Build one time. Build again only after `git pull`.

## 4. Run the scan

```bash
mkdir -p "OUT_DIR"
docker run --rm --platform linux/amd64 --network none \
  --user "$(id -u):$(id -g)" \
  -v "TARGET_REPO":/src:ro \
  -v "OUT_DIR":/out \
  cbom-extractor
```

- `:ro` mounts the repo read only. The scan never changes the user's repo.
- `--network none`: the scan needs no network. Keep this flag.
- `--user` makes the result files belong to the user.
- For a date other than today, add `--policy-date YYYY-MM-DD` at the end of the command.
- Each scanner stops after 900 seconds. For a very large repo, add `-e CBOM_LEG_TIMEOUT_S=1800` before `cbom-extractor`.

The last line of the output is one JSON line. The shape is like this (the numbers here are examples, not a real result):

```json
{"legs": {"opengrep": "ok", "cipherscope": "ok"}, "skipped_files": {"timeout": 0, "parse error": 0}, "summary": {"algorithm": 0}, "status": {"acceptable": 0, "quantum-vulnerable": 0}, "found_by": {"opengrep": 0, "cipherscope": 0}}
```

Each value in `legs` must be `ok`. If one is not `ok`, show the user the log file `OUT_DIR/legs/<name>.log` and the value (for example `timeout after 900s`).

`legs` can also hold `opengrep-retry`: opengrep scans a file again on one job when the file timed out in the full scan.

`skipped_files` counts the files that opengrep did not scan in full. `timeout`: opengrep did not scan the file, also after the retry. `parse error`: opengrep did not parse some lines of the file (for example Swift macros, or a Python 3.12 generic function). If a count is not 0, tell the user that findings in these files can be missing. `cbom-result.json` lists each file and its reason in `skipped_files`.

## 5. Report to the user

Read `OUT_DIR/cbom-result.json` and tell the user:

1. The path of `cbom-result.json`.
2. The number of assets for each status.
3. Each asset with status `disallowed` or `deprecated`: its name, status, note and locations (file:line).
4. The number of `quantum-vulnerable` assets, and that they become `deprecated` from 2031-01-01 and `disallowed` from 2036-01-01 under the current policy.
5. Each asset where `size` is `null` and the `note` names a key size (for example `key < 2048 bits disallowed now`): tell the user that the tool did not check the key size, so the real status can be worse than the one shown.
6. Each asset with `unconfirmed_locations`: tell the user that these lines need a manual check (see "Output files").
7. Each asset with an `advisory`: its name, advisory id, `dependency` and locations. These lines call a library function that uses a weak default in the locked library version.

This command prints the same summary if Python 3 is on the machine:

```bash
python3 -c '
import json, re, sys
d = json.load(open(sys.argv[1]))
print("status:", d["status"])
for a in d["assets"]:
    loc = ", ".join(a["locations"][:5])
    if a["status"] in ("disallowed", "deprecated", "quantum-vulnerable"):
        print(a["status"], "|", a["name"], "|", a["note"], "|", loc)
    if a["size"] is None and re.search(r"\d+ bits", a["note"] or ""):
        print("key size not checked |", a["name"], "|", a["note"], "|", loc)
    if a["unconfirmed_locations"]:
        print("manual check |", a["name"], "|", ", ".join(a["unconfirmed_locations"][:5]))
    if a["advisory"]:
        print("advisory |", a["advisory"], "|", a["name"], "|", a["dependency"], "|", loc)
' "OUT_DIR/cbom-result.json"
```

## Output files

| File | What it holds |
|---|---|
| `cbom-result.json` | Main result. `assets`: one entry per algorithm with `name`, `family`, `status`, `note`, `source` (the NIST document), `strength_bits`, `locations` (file:line) and `found_by` (the scanner). Also counts by status. |
| `cbom.cdx.json` | The same findings as a CycloneDX 1.7 CBOM for other tools. It has no status and no NIST data. |
| `legs/` | Raw output and log of each scanner (opengrep, cipherscope). Use it to find the cause of an error. |

`advisory` in an asset is a GHSA id. The call at `locations` leaves the algorithm to the library default, and `dependency` gives the library version and the lockfile it came from. A version from `package.json` with "no lockfile" is the lowest version of the range: the installed version can be higher. `advisories` at the top of `cbom-result.json` counts the assets per advisory.

`unconfirmed_locations` in an asset lists lines where only an algorithm name was found in a file that imports no known crypto library. Tell the user that these lines need a manual check. `name_only_assets` at the top of `cbom-result.json` is the number of assets where all locations are of this type.

## Rules for you, the agent

- Do not change the user's repo. Do not change files in this repo. The one exception is `git submodule update` in step 2.
- Do not upload, send or commit the results. A CBOM shows where weak crypto is, so treat it like a security scan result.
- Do not remove `--network none` or `:ro`.
- If a step fails and the fix is not in this file, stop and show the user the error. Do not try other images or tools.

## Errors

| Error | Cause | Fix |
|---|---|---|
| `cipherscope has no linux-arm64 release` during build | `--platform linux/amd64` is missing | Add `--platform linux/amd64` to `docker build` and `docker run`. |
| `FileNotFoundError: ... policy.json` during the scan | The image was built with an empty rules submodule | Run `git submodule update --init --recursive`, then build again. |
| `Permission denied` on `/out` | Docker cannot write to `OUT_DIR` | Make sure `OUT_DIR` exists and the user can write to it. Keep `--user "$(id -u):$(id -g)"`. |
| `timeout after 900s` in `legs` | The repo is very large | Add `-e CBOM_LEG_TIMEOUT_S=1800` and run again. |
| A path error on macOS or Windows | Docker Desktop does not share that folder | Add the folder in Docker Desktop, Settings, Resources, File sharing. |
