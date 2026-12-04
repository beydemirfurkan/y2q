---
name: y2q
description: Find and fix quantum-vulnerable cryptography (RSA, Diffie-Hellman, elliptic curves) in a codebase, server configuration or TLS/SSH endpoint with the y2q scanner. Use when asked about post-quantum readiness, a PQC migration, harvest now decrypt later, ML-KEM or ML-DSA adoption, a cryptographic inventory or CBOM, or the NIST IR 8547 deadlines of 2030 and 2035.
---

# Post-quantum inventory with y2q

y2q reports where a project or server still depends on public-key cryptography
that a large quantum computer would break, and which of it to move first.

## 1. Make sure y2q is there

```sh
y2q --version
```

If it is missing, ask before installing, then use one of:

```sh
curl --proto '=https' --tlsv1.2 -LsSf https://github.com/beydemirfurkan/y2q/releases/latest/download/y2q-installer.sh | sh
brew install beydemirfurkan/tap/y2q
```

## 2. Scan

```sh
y2q --json .                      # a repository or directory
y2q --json example.com            # TLS on port 443
y2q --json ssh://example.com      # SSH on port 22
```

Scan what the user asked about. Endpoints must be ones they own or run: say
which hosts you are about to contact when they did not name them.

## 3. Read the result

`targets[]` has one entry per target.

- An endpoint has `score.total` from 0 to 100 and `findings[]`.
- A directory has `files.occurrences[]`, each with `path`, `line`, `rule`,
  `algorithm`, `usage`, `urgency`, `confidence`, `evidence` and often `fix`.
- `summary.inventory` holds the counts for directories.

`urgency` decides the order of work:

| Value | Meaning | What to do |
|---|---|---|
| `now` | Key exchange, public-key encryption, or a server setting that keeps post-quantum key exchange off. Traffic recorded today can be decrypted later. Also anything weak today, such as RSA-1024. | Fix in this change if the fix is a setting. Propose a plan if it is code. |
| `plan` | Signatures, certificates, stored keys, JWT algorithms. Only attackable at the time; nothing recorded today is at risk. | List them. Do not rewrite them unless asked. |
| `ok` | Already post-quantum or hybrid. | Nothing. |

Leave out occurrences with `in_tests: true` unless the user asks about tests.
Treat `confidence: "low"` as a lead to check, not a fact.

## 4. Fix what can be fixed safely

- **Server settings** (`usage: "configuration"`): apply the `fix` text. It
  names the setting and the software version it needs; check that version
  before changing a production file.
- **Key exchange in code**: move to a hybrid of a classical and a post-quantum
  algorithm (X25519 with ML-KEM-768) through a maintained library. Both sides
  of the connection must change, so describe the rollout before editing.
- **Signatures, certificates, JWT**: these wait for certificate authorities,
  identity providers and library support. Record them; do not swap algorithms.

Do not:

- write your own implementation of any cryptographic algorithm
- remove the classical half of a hybrid exchange
- change a wire format, token algorithm or stored key type without the user
  agreeing to the migration
- tell the user that RSA or elliptic curves are broken. They are not; the
  concern is traffic recorded now and decrypted years from now.

## 5. Check and report

Run the scan again and compare `summary` with the first run. Then tell the
user, in this order: what was scanned, the counts or score before and after,
what you changed, and what is left under `plan` with no action needed yet.

To keep new uses out from now on, offer a baseline for CI:

```sh
y2q . --write-baseline .y2q-baseline.json
y2q . --baseline .y2q-baseline.json --fail-on now   # exit 1 only on new findings
```

## Exit codes

`0` scanned; `1` a gate set with `--fail-on` or `--fail-under` failed; `2`
a target could not be scanned or the arguments were wrong.
