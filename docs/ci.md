# Running y2q in CI

## GitHub Actions

```yaml
name: y2q
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # only for the code scanning upload

jobs:
  y2q:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: beydemirfurkan/y2q@v0.1.1
        with:
          fail-on: now
          baseline: .y2q-baseline.json
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: y2q.sarif
```

The step prints the report, adds it to the job summary and writes `y2q.sarif`.
It fails when `fail-on` or `fail-under` say so; `if: always()` uploads the
findings either way.

| Input | Default | Meaning |
|---|---|---|
| `targets` | `.` | Paths or endpoints, separated by spaces |
| `fail-on` | | `now` or `plan`: fail when files have findings this urgent |
| `fail-under` | | Fail when an endpoint scores below this value |
| `baseline` | | Baseline file; findings recorded in it are not counted |
| `sarif` | `y2q.sarif` | Where to write SARIF; empty writes none |
| `cbom` | | Where to write a CycloneDX 1.6 CBOM |
| `args` | | Extra arguments for y2q |
| `version` | `latest` | Release to install |

In code scanning, "act now" findings show as medium severity and "plan" as low.
Neither fails a pull request by itself; `fail-on` is the gate.

### Starting with a baseline

```sh
y2q . --write-baseline .y2q-baseline.json
git add .y2q-baseline.json
```

From then on the job fails only when a change adds a finding. Re-run the
command when you have removed some and want the file to shrink.

One baseline can cover several directories (`y2q services/a services/b
--write-baseline ...`). It then matches each finding within its own
directory, so the same file in two services is tracked twice.

### Checking endpoints on a schedule

```yaml
on:
  schedule:
    - cron: "0 6 * * 1"

jobs:
  endpoints:
    runs-on: ubuntu-latest
    steps:
      - uses: beydemirfurkan/y2q@v0.1.1
        with:
          targets: example.com api.example.com ssh://git.example.com
          fail-under: 70
          sarif: ""
```

## Other CI systems

The container image holds only the y2q binary:

```sh
docker run --rm -v "$PWD:/src" ghcr.io/beydemirfurkan/y2q --fail-on now .
```

GitLab CI:

```yaml
y2q:
  image:
    name: ghcr.io/beydemirfurkan/y2q
    entrypoint: [""]
  script:
    - y2q --fail-on now --baseline .y2q-baseline.json .
```

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Scan finished and no limit was crossed |
| 1 | `--fail-on` or `--fail-under` was crossed |
| 2 | A target could not be scanned, or the arguments were wrong |

An unreachable endpoint fails the run with 2 even when the others pass: a
gate cannot vouch for what it did not see.
