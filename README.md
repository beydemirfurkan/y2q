<div align="center">

# y2q

**Find the cryptography a quantum computer would break, before the traffic you send today is recorded.**

One command scans TLS and SSH endpoints, keys, certificates, server settings,
source code and dependencies, and tells you what to change first.

[![CI](https://github.com/beydemirfurkan/y2q/actions/workflows/ci.yml/badge.svg)](https://github.com/beydemirfurkan/y2q/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/beydemirfurkan/y2q?sort=semver)](https://github.com/beydemirfurkan/y2q/releases)
[![crates.io](https://img.shields.io/crates/v/y2q)](https://crates.io/crates/y2q)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Written in Rust](https://img.shields.io/badge/written%20in-Rust-orange)](Cargo.toml)

[Quick start](#quick-start) · [What it finds](#what-it-finds) · [The web today](#the-web-today) · [In CI](#in-ci) · [AI agents](#ai-agents) · [FAQ](#faq)

<img src="docs/assets/demo.gif" width="830" alt="y2q scanning cloudflare.com, github.com and ssh://github.com, then a directory of server settings">

<sub>Same company, two answers: GitHub's SSH already uses post-quantum key exchange, its HTTPS does not.<br>
Then a directory: the line to change, and how.</sub>

</div>

## Why now

A large quantum computer would break RSA, Diffie-Hellman and elliptic-curve
cryptography. Nobody has one yet, and RSA and elliptic curves are not broken
today. The risk is already here for one reason: **traffic recorded today can
be decrypted later.** That is *harvest now, decrypt later*, and the deadlines
are set:

- **Your users are ready.** Chrome 131+, Firefox 132+ and OpenSSL 3.5+ use the
  hybrid key exchange X25519MLKEM768 by default. A server that does not offer
  it quietly falls back to classical key exchange.
- **NSA [CNSA 2.0](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF):**
  web browsers, servers and cloud services use quantum-resistant algorithms
  exclusively by 2033.
- **[NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547):** RSA and elliptic
  curves are deprecated after 2030 and disallowed after 2035.
- **[OMB M-23-02](https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf):**
  US federal agencies inventory their quantum-vulnerable cryptography every year.

Every migration starts with an inventory. y2q is that inventory, in one
command, and it puts first what is exposed today.

## Quick start

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.sh | sh
y2q your-domain.com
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

Point it at a repository and it inventories the code, keys and settings,
with a file, a line and a fix for each finding:

```console
$ y2q .
. (files)                                                               32 files
  act now     11  can be recorded now and decrypted later, or weak today
  plan        23  signatures, keys and certificates to migrate by 2035
  ok           5  post-quantum, or the algorithm cannot be read
  also         1  in tests, docs and examples; not counted above

  act now  ECDH 2, classical key exchange 2, Diffie-Hellman 1, RSA 1, RSA-102...
    ECDH                    key exchange   app/session.py:9
      return private_key.exchange(ec.ECDH(), peer_public_key)
    classical key exchange  configuration  deploy/nginx/site.conf:4
      ssl_ecdh_curve X25519:prime256v1;
      Fix: Put X25519MLKEM768 at the front of the list (it needs OpenSSL 3.5 or
      newer), or drop the setting to use the library's defaults.
    classical key exchange  configuration  deploy/ssh/sshd_config:3
      KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
      Fix: Put mlkem768x25519-sha256 and sntrup761x25519-sha512 at the front of
      the list, or drop the line to use OpenSSH's defaults.
  [...]
```

<details>
<summary><b>Other ways to install</b></summary>

```sh
# Homebrew
brew install beydemirfurkan/tap/y2q

# Windows (PowerShell)
powershell -ExecutionPolicy Bypass -c "irm https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.ps1 | iex"

# Docker
docker run --rm ghcr.io/beydemirfurkan/y2q example.com

# Rust toolchain
cargo install y2q
```

One binary, no configuration file, no runtime. Archives for Linux, macOS and
Windows on x86-64 and ARM64 are on the [releases page](https://github.com/beydemirfurkan/y2q/releases).

</details>

### Scan anything

```sh
y2q example.com                     # TLS on 443
y2q example.com:8443 ssh://host     # several targets at once
y2q smtp://mx.example.com           # STARTTLS: smtp, imap, pop3, ldap, postgres, xmpp, ftp
y2q imaps://mail.example.com        # implicit TLS: smtps, imaps, pop3s, ldaps, ftps
y2q --sni example.com 192.0.2.10    # one host name at a given address
y2q -f hosts.txt                    # a list, one target per line
y2q . /etc/ssh /etc/nginx           # code, keys and server settings
```

## What it finds

| Target | What y2q reads |
|---|---|
| **TLS** | The key exchange a browser-like handshake negotiates, every post-quantum group the server accepts, the protocol version (down to SSL 3.0), the certificate chain |
| **SSH** | Key exchange and host key algorithms |
| **Keys and certificates** | PEM, DER, OpenSSH, certificate requests, Java keystores: algorithm, key size, signature. Encrypted keys and PKCS#12 files are listed without an algorithm |
| **Server settings** | OpenSSH, nginx, Apache httpd, HAProxy |
| **Source code** | Python, JavaScript/TypeScript, Go, Java/Kotlin, Rust, C/C++ (OpenSSL), C#, Ruby, PHP, and JWT algorithms in any of them |
| **Dependencies** | npm, PyPI, Go modules, Cargo, Maven, Gradle, NuGet |

Every finding gets one label, by what is exposed and when:

| Label | Applies to | Why |
|---|---|---|
| **`act now`** | Key exchange, public-key encryption, settings that turn post-quantum key exchange off, keys weak even today (RSA-1024) | Traffic and data recorded today can be decrypted later |
| **`plan`** | Signatures, certificates, stored keys | Forging a signature needs the quantum computer at the time of the attack. Migrate before 2035 |
| **`ok`** | ML-KEM, ML-DSA, SLH-DSA and hybrids | Already post-quantum |

An endpoint also gets a score from 0 to 100, with key exchange worth 70
points because it is the part exposed today. [How the score works](docs/scoring.md).

## The web today

y2q measured the most visited sites on 4 December 2026 ([method, data and
scripts](study/README.md)):

| | Answered on 443 | Post-quantum key exchange | No TLS 1.3 | Post-quantum certificate |
|---|---:|---:|---:|---:|
| Top 1,000 domains (Tranco) | 771 | **63%** | 16% | 0 |
| Top 100 `.tr` domains | 98 | **29%** | 23% | 0 |

In the 100 most starred repositories on GitHub (Python, JavaScript,
TypeScript, Go, Java), 32 use RSA, Diffie-Hellman or elliptic curves outside
their tests, and 11 have findings to act on now: 45 in all, each read by
hand.

The measurement repeats every Monday:
**[the post-quantum web](https://beydemirfurkan.github.io/y2q/)** has every domain, a
badge for each, and the [December report](https://beydemirfurkan.github.io/y2q/report/2026-12.html).

Is your site in the majority or the minority? `y2q your-domain.com` takes
seconds.

## In CI

Fail a pull request when it adds quantum-vulnerable key exchange, and send
every finding to GitHub code scanning:

```yaml
- uses: beydemirfurkan/y2q@v0.1.0
  with:
    fail-on: now
    baseline: .y2q-baseline.json
- uses: github/codeql-action/upload-sarif@v4
  if: always()
  with:
    sarif_file: y2q.sarif
```

| Flag | Effect |
|---|---|
| `--json[=FILE]` | Report as JSON ([format](docs/agents.md#the-json-report)) |
| `--sarif[=FILE]` | SARIF 2.1.0 for GitHub code scanning |
| `--cbom[=FILE]` | CycloneDX 1.6 cryptographic bill of materials, for compliance inventories |
| `--fail-on now\|plan` | Exit 1 when files have findings this urgent |
| `--fail-under N` | Exit 1 when an endpoint scores below N |
| `--write-baseline FILE`, `--baseline FILE` | Record today's findings, then fail only on new ones |

Exit status: `0` scanned, `1` a limit was crossed, `2` a target could not be
scanned or the arguments were wrong. A line that says `y2q:ignore`, or the
line below it, is left out of the counts. More: [docs/ci.md](docs/ci.md).

## AI agents

y2q never prompts, and every finding carries a path, a line and a fix, so a
coding agent can run it, fix what it finds and run it again.

```sh
y2q --json .                         # from a shell
y2q mcp                              # MCP server on stdio, one read-only tool: scan
npx skills add beydemirfurkan/y2q    # Agent Skill: scan, fix, scan again
```

Client setup and the JSON format: [docs/agents.md](docs/agents.md).

## Safe to point at anything

- **Read-only.** An endpoint receives one TLS handshake and a few ClientHello
  messages, or an SSH version exchange. No login, no HTTP request, no
  application data. Over STARTTLS, only the greeting and the upgrade.
- **Local.** Files are read, never changed, and nothing about them leaves
  your machine. y2q connects only to the endpoints you name. No telemetry.
- **Explainable.** Every finding shows its evidence: the file and line, or what
  the server answered.
- **Quiet.** A false positive is a bug. Tests, documentation, examples and
  vendored code are kept out of the counts, and every rule ships with a line it
  must match and, where a near miss is likely, one it must not.

## FAQ

**Is RSA broken?** No. RSA and elliptic curves are safe against today's
computers. The problem is data recorded now and kept until a quantum computer
exists, and the years a migration takes.

**Why is key exchange "act now" but certificates only "plan"?** Key exchange
protects the confidentiality of the session; once recorded, it can be attacked
later. A signature is checked during the handshake; forging it needs the
quantum computer at that moment, so there is time to migrate.

**How is this different from a TLS scanner?** TLS scanners grade the protocol
versions and cipher suites of a server. y2q asks one question across
endpoints, files, code and dependencies: what does a quantum computer break,
and what has to change first. It finds the `KexAlgorithms` line, the
`ec.ECDH()` call and the RSA-1024 key, not only the handshake.

**My CDN already offers post-quantum key exchange. Am I done?** For the hop
from the browser to the CDN. Scan your origin, your mail server and your SSH
hosts too; y2q measures what answers where it runs.

**What does it not see?** Algorithms chosen through variables (rules match one
line at a time), IPsec, container images and cloud key management services.

## Contributing

A source code rule is a few lines of TOML with an example it must match, no
Rust needed: [docs/rules.md](docs/rules.md). Reports of false positives are as
welcome as new rules. See [CONTRIBUTING.md](CONTRIBUTING.md), and
[SECURITY.md](SECURITY.md) for reporting a vulnerability.

| | |
|---|---|
| [docs/scoring.md](docs/scoring.md) | Score formula, labels, what is sent to an endpoint |
| [docs/rules.md](docs/rules.md) | Writing a source code rule |
| [docs/ci.md](docs/ci.md) | GitHub Action, baselines, other CI systems |
| [docs/agents.md](docs/agents.md) | JSON format, MCP server, Agent Skill |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |

If y2q found something you did not know about, a star helps others find it.

## License

Apache-2.0
