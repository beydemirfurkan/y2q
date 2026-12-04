# y2q

**Find where you still rely on RSA and elliptic curves, and what to move first.**

[![CI](https://github.com/beydemirfurkan/y2q/actions/workflows/ci.yml/badge.svg)](https://github.com/beydemirfurkan/y2q/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/beydemirfurkan/y2q)](https://github.com/beydemirfurkan/y2q/releases)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)

![y2q scanning an endpoint, three endpoints and a directory](docs/assets/demo.gif)

y2q is an inventory tool for the post-quantum migration. Point it at a TLS or
SSH endpoint, a directory or a repository. It tells you which key exchange and
signature algorithms are in use, which of them a quantum computer would break,
and which ones to deal with first.

RSA is not broken, and nothing here says it is. y2q is not an alarm. It answers
"how ready are we?" with a number and a short list.

## Install

```sh
# macOS and Linux
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.sh | sh

# Homebrew
brew install beydemirfurkan/tap/y2q

# Windows
powershell -ExecutionPolicy Bypass -c "irm https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.ps1 | iex"

# Docker
docker run --rm ghcr.io/beydemirfurkan/y2q example.com
```

Or download a binary from the [releases](https://github.com/beydemirfurkan/y2q/releases),
or build it with `cargo install --git https://github.com/beydemirfurkan/y2q`.
It is a single binary with no configuration file.

## Use

```sh
y2q example.com            # TLS on port 443
y2q ssh://example.com      # SSH on port 22
y2q .                      # keys, certificates, settings and code in a directory
y2q -f hosts.txt           # many endpoints, one per line
```

y2q works out what each target is. An endpoint gets a score from 0 to 100; a
directory gets counts. Both use three labels:

| Label | Meaning |
|---|---|
| **act now** | Key exchange and public-key encryption. Traffic recorded today can be decrypted once a large quantum computer exists, so the exposure has already started. Also anything weak today, such as RSA-1024. |
| **plan** | Signatures, certificates and stored keys. They can only be attacked at the time, so nothing recorded today is at risk. NIST will disallow them after 2035. |
| **ok** | Post-quantum or hybrid already. |

Every finding comes with what y2q saw, as a file and line or as the handshake
it completed, and where y2q knows it, the setting that fixes it.

Endpoints:

```console
$ y2q cloudflare.com github.com ssh://github.com
cloudflare.com:443 (TLS)                                                  90/100
  key exchange    X25519MLKEM768 (hybrid post-quantum)                        ok
  authentication  ECDSA P-256 key, ecdsa-with-SHA256                        plan
  protocol        TLS 1.3, TLS13_AES_256_GCM_SHA384                           ok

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

github.com:22 (SSH)                                                       90/100
  key exchange    mlkem768x25519-sha256 (hybrid post-quantum)                 ok
  authentication  ssh-ed25519, ecdsa-sha2-nistp256, rsa-sha2-512, rsa-s...  plan
  protocol        SSH-2.0-91c8027f                                            ok

3 endpoints: 3 scanned, mean score 67, 2 with post-quantum key exchange
How to read this: https://github.com/beydemirfurkan/y2q/blob/main/docs/scoring.md
```

A directory:

```console
$ y2q deploy
deploy (files)                                                           3 files
  act now      3  can be recorded now and decrypted later, or weak today
  plan         0  signatures, keys and certificates to migrate by 2035
  ok           1  already post-quantum

  act now  classical key exchange 2, TLS 1.3 not enabled 1
    TLS 1.3 not enabled     configuration  nginx/site.conf:3
      ssl_protocols TLSv1.2;
      Fix: Enable TLS 1.3: post-quantum key exchange is not defined for older
      versions.
    classical key exchange  configuration  nginx/site.conf:4
      ssl_ecdh_curve X25519:prime256v1;
      Fix: Put X25519MLKEM768 at the front of the list (it needs OpenSSL 3.5 or
      newer), or drop the setting to use the library's defaults.
    classical key exchange  configuration  ssh/sshd_config:3
      KexAlgorithms curve25519-sha256,ecdh-sha2-nistp256
      Fix: Put mlkem768x25519-sha256 and sntrup761x25519-sha512 at the front of
      the list, or drop the line to use OpenSSH's defaults.

How to read this: https://github.com/beydemirfurkan/y2q/blob/main/docs/scoring.md
```

How the score is calculated: [docs/scoring.md](docs/scoring.md).

## What it looks at

| Target | What y2q reads |
|---|---|
| TLS endpoint | The key exchange a browser would get, the post-quantum groups the server accepts, TLS versions, the certificate chain |
| SSH endpoint | Key exchange and host key algorithms, from the server's opening message |
| Keys and certificates | PEM, DER and OpenSSH files: algorithm, key size, signature |
| Server configuration | OpenSSH, nginx, Apache httpd and HAProxy settings that leave out post-quantum key exchange or TLS 1.3 |
| Source code | Python, JavaScript/TypeScript, Go and Java/Kotlin API calls, JWT algorithm names |
| Dependencies | Libraries that exist for one kind of public-key cryptography |

On the network, y2q does what a connecting client does: one TLS handshake and a
few ClientHello messages, or reading an SSH server's algorithm list. It never
logs in, sends no application data and contacts nothing but the targets you
give it.

In files, findings under tests, documentation and examples are listed
separately and kept out of the counts, and vendored code is skipped. A false
alarm costs the reader more than a miss, so y2q treats false positives as bugs.

## With an AI agent

Finding the old algorithms is the tedious half of a migration, and changing
them is the other half. A coding agent can do both when the scanner gives it a
file, a line and a fix, so y2q is built to be run by one: no configuration, no
prompts, JSON on request.

```sh
y2q --json .                       # any agent that can run a command
claude mcp add y2q -- y2q mcp      # as an MCP server, here for Claude Code
npx skills add beydemirfurkan/y2q  # a skill that teaches the whole loop
```

A prompt that works as it is:

> Run `y2q --json .` and read the findings. Fix the ones with urgency `now`
> that are server settings. For `now` findings in code, propose a migration to
> hybrid key exchange and wait for my answer. List the `plan` findings without
> changing them. Run y2q again and show me the counts before and after.

The JSON format, the MCP tool and setup for other clients:
[docs/agents.md](docs/agents.md). Agents working on y2q itself start at
[AGENTS.md](AGENTS.md).

## In CI

```yaml
- uses: beydemirfurkan/y2q@v0.1.0
  with:
    fail-on: now
    baseline: .y2q-baseline.json
```

A codebase that has used RSA for ten years will not be clean on day one. A
baseline records what is there, so the build fails only on what a change adds:

```sh
y2q . --write-baseline .y2q-baseline.json
y2q . --baseline .y2q-baseline.json --fail-on now
```

y2q also writes SARIF for GitHub code scanning (`--sarif`), a CycloneDX 1.6
cryptographic bill of materials (`--cbom`) and plain JSON (`--json`).
`--fail-under 70` gates on an endpoint's score. Details and a GitLab example:
[docs/ci.md](docs/ci.md).

## How ready is the web?

Measured with y2q on 4 December 2026:

| | Top 1,000 domains | Top 100 `.tr` domains |
|---|---:|---:|
| Answered TLS on port 443 | 765 | 97 |
| Post-quantum key exchange | 62% | 28% |
| Classical key exchange, TLS 1.3 | 21% | 48% |
| No TLS 1.3 | 17% | 24% |
| Post-quantum certificate | none | none |

Of the 100 most starred repositories in five languages, 31 contain RSA,
Diffie-Hellman or elliptic-curve cryptography outside their tests, and 10 use
it for key exchange or encryption.

Method, raw data and the scripts to repeat it: [study/](study/README.md).

## Why now

- On 2 December 2026 the US Office of the National Cyber Director, NSA and CISA
  [asked](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)
  industry and government to speed up the move to post-quantum cryptography.
  The same statement says recent advances "do not present an immediate and
  widespread threat".
- Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle
  [backed it](https://www.anthropic.com/news/joint-statement-post-quantum-cryptography)
  the same day.
- Cloudflare [moved its own deadline](https://blog.cloudflare.com/project-quantum-leap/)
  for being fully post-quantum from 2029 to 2027.
- [NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547), final since October
  2026, deprecates RSA, Diffie-Hellman and elliptic-curve cryptography after
  2030 and disallows them after 2035.

The first step in every one of these plans is the same: find out where the old
algorithms are. That is the step y2q does.

## Next to other tools

y2q does not replace [testssl.sh](https://github.com/testssl/testssl.sh) or
[ssh-audit](https://github.com/jtesta/ssh-audit). They check an endpoint
against today's attacks in far more depth. y2q asks one question, about a
later attacker, and asks it of endpoints, settings and code alike so that the
answers can be compared and tracked in CI.

## Limits

- Source code rules match one line at a time. They do not follow data flow, so
  an algorithm name passed through a variable is missed.
- An endpoint is measured from where you run y2q. A CDN can answer differently
  elsewhere.
- y2q covers TLS and SSH. IPsec, container images and cloud key management
  services are not covered yet.
- The score says how far along a migration is. It is not a security rating.

## Contributing

A new source code rule is a few lines of TOML with an example line; see
[docs/rules.md](docs/rules.md) and [CONTRIBUTING.md](CONTRIBUTING.md). To report
a security problem, see [SECURITY.md](SECURITY.md).

## License

Apache-2.0
