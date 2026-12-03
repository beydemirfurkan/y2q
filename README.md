# y2q

Find where you still rely on RSA and elliptic curves, and what to move first.

y2q is an inventory tool for the post-quantum migration. Point it at a TLS or
SSH endpoint, a directory or a repository and it reports which key exchange and
signature algorithms are in use, which of them a quantum computer would break,
and what to change first.

RSA is not broken. There is no public evidence that it is. y2q is not an alarm;
it is a way to answer "how ready are we?" with a number.

## Status

Early development, not released yet. Endpoint scanning (TLS and SSH), file
scanning (keys, certificates, server configuration, source code and dependency
manifests), SARIF and CycloneDX output and baselines work.

## Usage

```sh
y2q example.com            # TLS on port 443
y2q example.com:8443       # TLS on another port
y2q ssh://example.com      # SSH on port 22
y2q .                      # keys, certificates, configuration and code in a directory
y2q -f hosts.txt           # many endpoints, one per line
y2q -v example.com         # every finding, including those that need no action
y2q --json example.com     # machine-readable output
y2q --fail-under 70 example.com   # exit code 1 if the score is below 70
y2q --fail-on now .               # exit code 1 if the directory has "act now" findings
```

y2q sends one TLS handshake and a few ClientHello messages, or reads an SSH
server's algorithm list, then disconnects. It never logs in and never sends
application data.

## Output formats

```sh
y2q --json .               # everything y2q found, as JSON
y2q --sarif .              # SARIF 2.1.0, for GitHub code scanning
y2q --cbom .               # CycloneDX 1.6 cryptographic bill of materials
y2q . --sarif=y2q.sarif --cbom=cbom.json   # write files, keep the text report
```

SARIF and the CBOM carry what the report counts. Findings in tests,
documentation and examples are only in the JSON.

## Adopting it in an existing codebase

A codebase that has used RSA for ten years will not be clean on day one. Record
what is there, then fail only on what a change adds:

```sh
y2q . --write-baseline .y2q-baseline.json    # once; commit the file
y2q . --baseline .y2q-baseline.json --fail-on now
```

Findings are matched by rule, file and the text of the line, so moving code
does not invalidate the baseline. Baselines cover files; for endpoints use
`--fail-under`.

## What it looks for in files

| Where | What |
|---|---|
| Keys and certificates | PEM, DER and OpenSSH formats: algorithm, key size, signature |
| Server configuration | OpenSSH, nginx, Apache httpd, HAProxy settings that leave out post-quantum key exchange or TLS 1.3 |
| Source code | Python, JavaScript/TypeScript, Go and Java/Kotlin API calls, JWT algorithm names |
| Dependencies | Libraries that exist for one kind of public-key cryptography |

Findings in tests, documentation and examples are listed separately and kept
out of the counts. Rules live in [`rules/`](rules); adding one is a few lines of
TOML, see [docs/rules.md](docs/rules.md).

## Install

There is no release yet. Until there is, build from source with a current Rust
toolchain:

```sh
cargo build --release
./target/release/y2q example.com
```

## In CI

y2q ships a GitHub Action and a container image, and writes SARIF for code
scanning. See [docs/ci.md](docs/ci.md).

## How to read the results

See [docs/scoring.md](docs/scoring.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). To report a security problem, see
[SECURITY.md](SECURITY.md).

## License

Apache-2.0
