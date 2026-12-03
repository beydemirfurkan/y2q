# y2q

**Find where you still rely on RSA and elliptic curves, and what to move first.**

[Türkçe](README.tr.md)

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
it completed, and where y2q knows it, the setting that fixes it. How the score
is calculated: [docs/scoring.md](docs/scoring.md).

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
