# Contributing

Thanks for looking. The most useful contributions are small: a rule for an API
y2q does not know, a false positive with the line that caused it, a server
setting it should understand.

## Where to start

Issues labelled [good first issue](https://github.com/beydemirfurkan/y2q/labels/good%20first%20issue)
say which file to change and how to check the result. Most need no Rust.

## Adding a country to the leaderboard

The [post-quantum web](https://beydemirfurkan.github.io/y2q/) measures the
100 highest-ranked domains of each country listed in
[study/lists.toml](study/lists.toml). Add an entry with the country's
top-level domain as `id`, check that the Tranco list has at least 100 domains
under it, and open a pull request. The next Monday's run measures it.

## Build and test

```sh
cargo build
cargo test
cargo fmt --check
cargo clippy --all-targets -- -D warnings
```

CI runs the last three on every pull request. [AGENTS.md](AGENTS.md) has a map of the
code, for people and for coding agents.

## Adding a source code rule

A rule is a few lines of TOML in `rules/`, with an example line the test suite
checks. See [docs/rules.md](docs/rules.md). No Rust needed.

## Reporting a false positive

Open an issue with the line y2q flagged, the rule id from `--json` and why it
is wrong. A finding that sends someone to look at harmless code costs more than
a missed one, so false positives are treated as bugs.

## What y2q will not do

- Call RSA or elliptic curves broken. They are not.
- Send anything to an endpoint beyond what a connecting client sends: a TLS
  handshake, a few ClientHello messages, the SSH algorithm exchange.
- Score a codebase from 0 to 100. Endpoints get a score; code gets counts.

## Pull requests

- Branch from `main`; one change per pull request.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org):
  `feat: ...`, `fix: ...`, `docs: ...`.
- If the change affects what y2q reports, say how you checked it.

## Releasing

Releases are built by [dist](https://axodotdev.github.io/cargo-dist/) when a
version tag is pushed.

1. Set `version` in `Cargo.toml`, run `cargo build` to update `Cargo.lock`,
   add the release to `CHANGELOG.md`, merge.
2. `git tag v0.1.0 && git push origin v0.1.0`
3. `cargo publish` from the tag, with a crates.io token that can publish `y2q`.
4. Copy `y2q.rb` from the release assets to `Formula/y2q.rb` in
   [beydemirfurkan/homebrew-tap](https://github.com/beydemirfurkan/homebrew-tap).

The release workflow builds the archives and installers, creates the GitHub
release and pushes the container image to `ghcr.io`. After changing
`dist-workspace.toml`, run `dist generate` and commit the workflow it writes.
