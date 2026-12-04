# Working on y2q

For AI agents and people changing this repository. To *use* y2q from an agent,
read [docs/agents.md](docs/agents.md) instead.

y2q is a Rust command line tool that inventories quantum-vulnerable public-key
cryptography: on TLS and SSH endpoints, and in keys, certificates, server
settings, source code and dependencies on disk.

## Checks

Run all four before opening a pull request; CI runs them with warnings as errors.

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
```

## Where things are

| Path | What |
|---|---|
| `src/main.rs` | Command line: flags, output files, exit codes |
| `src/target.rs` | Decides whether an argument is an endpoint or a path |
| `src/scan.rs` | Runs the probes for each target and collects what they saw |
| `src/probe/` | TLS, SSH and STARTTLS: what is sent and how the answer is read |
| `src/files/` | Keys and certificates, server settings, source code rules, dependencies |
| `rules/*.toml` | Source code rules, one file per language, compiled into the binary |
| `src/catalog.rs` | Which algorithm is quantum-vulnerable: the one place that decides |
| `src/assess.rs` | Judges an endpoint once: key exchange and authentication verdicts |
| `src/score.rs`, `src/findings.rs` | Points and findings from those verdicts; scoring explained in `docs/scoring.md` |
| `src/report.rs`, `src/sarif.rs`, `src/cbom.rs` | Text and JSON, SARIF 2.1.0, CycloneDX 1.6 |
| `src/baseline.rs` | Baseline files for CI |
| `src/mcp.rs` | `y2q mcp`, the Model Context Protocol server |
| `tests/fixtures/sample/` | A small project with one of everything y2q detects |
| `study/` | The readiness measurement: scripts, method, results |
| `site/` | The weekly leaderboard on GitHub Pages, built from study runs by `site/build.py` |

## Common changes

**A source code rule.** Add an entry to `rules/<language>.toml` with an
`example` line and, if a near miss is likely, a `counter_example`. The test
suite checks both. No Rust needed; see `docs/rules.md`.

**A false positive.** Reproduce it with the flagged line as a
`counter_example`, then tighten the pattern or add `unless`. Do not delete a
rule to silence it.

**Anything that changes what is reported.** `tests/files.rs` pins the counts
for `tests/fixtures/sample`: update the fixture and the expected numbers
together, and say in the pull request how you checked the change on real code.

## Rules of the project

- A false positive is a bug. When in doubt, a rule should stay quiet.
- Never describe RSA or elliptic curves as broken, in output, docs or commit
  messages. Urgent means "recorded today, decrypted later", or weak today.
- An endpoint gets what a connecting client sends and nothing more: no login,
  no application data.
- Every finding carries its evidence: a file and line, or the handshake.
- User-facing text and code comments are in English.
- Tests cover parsers, rules and output formats. Do not add tests that need
  the network.
- `.github/workflows/release.yml` is generated: change `dist-workspace.toml`
  and run `dist generate`.
- One change per pull request, branched from `main`, with a
  [Conventional Commits](https://www.conventionalcommits.org) title.
