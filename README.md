# y2q

Post-quantum readiness scanner for TLS and SSH endpoints, server configuration, keys and source code.

[![CI](https://github.com/beydemirfurkan/y2q/actions/workflows/ci.yml/badge.svg)](https://github.com/beydemirfurkan/y2q/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/beydemirfurkan/y2q)](https://github.com/beydemirfurkan/y2q/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

![y2q scanning an endpoint, three endpoints and a directory](docs/assets/demo.gif)

y2q lists the public-key cryptography a system depends on, marks what a quantum
computer would break, and orders it by when it has to change. It is an
inventory, not an alarm: RSA and elliptic curves are not broken today.

## Install

```sh
# macOS, Linux
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.sh | sh

# Homebrew
brew install beydemirfurkan/tap/y2q

# Windows
powershell -ExecutionPolicy Bypass -c "irm https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.ps1 | iex"

# Docker
docker run --rm ghcr.io/beydemirfurkan/y2q example.com
```

One binary, no configuration file. Other options: [release archives](https://github.com/beydemirfurkan/y2q/releases),
or `cargo install --git https://github.com/beydemirfurkan/y2q`.

## Usage

```sh
y2q example.com          # TLS, port 443
y2q ssh://example.com    # SSH, port 22
y2q smtp://mx.example.com           # STARTTLS: smtp, imap, pop3, ldap, postgres, xmpp, ftp
y2q --sni example.com 192.0.2.10    # a host name at a given address
y2q .                    # files and source code
y2q -f hosts.txt         # one target per line
```

```console
$ y2q github.com
github.com:443 (TLS)                                                      20/100
  key exchange    x25519 (classical)                                     act now
  authentication  ECDSA P-256 key, ecdsa-with-SHA256                        plan
  protocol        TLS 1.3, TLS13_AES_128_GCM_SHA256                           ok

  act now  Key exchange is not post-quantum
    Sessions use x25519. Someone who records this traffic today could decrypt it
    once a large quantum computer exists (harvest now, decrypt later).
    Fix: Enable the hybrid group X25519MLKEM768. OpenSSL 3.5 and newer offer it
    by default, so check that the server's group list does not leave it out
    (nginx: remove `ssl_ecdh_curve`, or set `ssl_ecdh_curve
    X25519MLKEM768:X25519:prime256v1;`). If a CDN or load balancer terminates
    TLS, enable it there.
    Seen: handshake completed with x25519; no post-quantum group accepted
  [...]
```

An endpoint is scored from 0 to 100 ([formula](docs/scoring.md)). A directory
is counted, not scored. Every finding has one label:

| Label | Applies to | Reason |
|---|---|---|
| `act now` | Key exchange, public-key encryption, settings that turn post-quantum key exchange off, keys that are weak today (RSA-1024) | Traffic recorded today can be decrypted once a quantum computer exists |
| `plan` | Signatures, certificates, stored keys | Forging them needs the quantum computer at the time of the attack. [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) disallows these algorithms after 2035 |
| `ok` | ML-KEM, ML-DSA and hybrids of a classical and a post-quantum algorithm | |

## Coverage

| Target | Detected |
|---|---|
| TLS endpoint | Negotiated key exchange group, post-quantum groups the server accepts, TLS versions down to SSL 3.0, certificate chain; directly or after STARTTLS (SMTP, IMAP, POP3, LDAP, PostgreSQL, XMPP, FTP) |
| SSH endpoint | Key exchange and host key algorithms |
| Keys and certificates | PEM, DER, OpenSSH, certificate requests, Java keystores: algorithm, key size, signature algorithm. Encrypted keys and PKCS#12 files are listed without an algorithm |
| Server configuration | OpenSSH, nginx, Apache httpd, HAProxy |
| Source code | Python, JavaScript/TypeScript, Go, Java/Kotlin, Rust, C/C++ (OpenSSL), C#, Ruby, PHP: cryptography API calls, JWT algorithms |
| Dependencies | `package.json`, `requirements*.txt`, `pyproject.toml`, `Pipfile`, `go.mod`, `Cargo.toml`, `pom.xml`, `build.gradle(.kts)`, `*.csproj`, `packages.config` |

- **Network.** An endpoint receives one TLS handshake and a few ClientHello
  messages, or an SSH version and algorithm exchange. No login, no application
  data.
- **Files.** Findings in tests, documentation and examples are listed
  separately and not counted. Vendored directories are not scanned. A line
  that says `y2q:ignore`, or the line below it, is left out and counted as
  ignored. Files over 2 MiB are skipped and counted as such.
- **Not detected.** Algorithm names passed through variables (rules match one
  line at a time), IPsec, container images, cloud key management services.
- **Vantage point.** An endpoint is measured from where y2q runs. A CDN can
  answer differently elsewhere.

## Output and CI

| Flag | Effect |
|---|---|
| `--json[=FILE]` | Report as JSON ([format](docs/agents.md#the-json-report)) |
| `--sarif[=FILE]` | SARIF 2.1.0, for GitHub code scanning |
| `--cbom[=FILE]` | CycloneDX 1.6 cryptographic bill of materials |
| `--fail-on now\|plan` | Exit 1 if files contain `act now` findings; with `plan`, any finding |
| `--fail-under N` | Exit 1 if an endpoint scores below N |
| `--write-baseline FILE` | Record the current file findings |
| `--baseline FILE` | Ignore recorded findings, so only new ones count |
| `--sni NAME` | TLS server name to send, when the target is an address |

Exit status: `0` scanned, `1` a `--fail-*` limit was crossed, `2` a target could
not be scanned or the arguments were wrong.

```yaml
- uses: beydemirfurkan/y2q@v0.1.0
  with:
    fail-on: now
    baseline: .y2q-baseline.json
```

Action inputs, baselines and other CI systems: [docs/ci.md](docs/ci.md).

## AI agents

y2q never prompts, and a finding carries a path, a line and a fix, so a coding
agent can run it and act on the result.

```sh
y2q --json .                         # from a shell
y2q mcp                              # MCP server on stdio; one read-only tool, `scan`
npx skills add beydemirfurkan/y2q    # Agent Skill: scan, fix, scan again
```

Client setup and the JSON format: [docs/agents.md](docs/agents.md). For agents
changing this repository: [AGENTS.md](AGENTS.md).

## Measurement

4 December 2026, the 1,000 highest-ranked domains in the Tranco list: 765
answer on port 443. Of those, 62% negotiate post-quantum key exchange, 17% do
not support TLS 1.3, and none serves a post-quantum certificate. Method, data
and scripts: [study/](study/README.md).

## Documentation

| | |
|---|---|
| [docs/scoring.md](docs/scoring.md) | Score formula, urgency labels, what is sent to an endpoint |
| [docs/rules.md](docs/rules.md) | Writing a source code rule (TOML, no Rust) |
| [docs/ci.md](docs/ci.md) | GitHub Action, baselines, other CI systems |
| [docs/agents.md](docs/agents.md) | JSON format, MCP server, Agent Skill |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) | Contributing and reporting a vulnerability |

Background: [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547) (transition
timeline) and the [joint statement by ONCD, NSA and CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
of 2 December 2026.

## License

Apache-2.0
