# How ready is the web for post-quantum cryptography?

A measurement made with y2q: the most visited websites, the most visited
`.tr` websites, and the most starred open source repositories. Everything
needed to repeat it is in this directory.

Latest results: [data/2026-12-04/summary.md](data/2026-12-04/summary.md).

The website measurement repeats every Monday on a GitHub Actions runner
([leaderboard.yml](../.github/workflows/leaderboard.yml)); each run is kept on
the `leaderboard-data` branch and shown at
[beydemirfurkan.github.io/y2q](https://beydemirfurkan.github.io/y2q/).

## What is measured

**Websites.** For each domain, y2q completes one TLS handshake in which it
lists the hybrid group X25519MLKEM768 first, as current browsers do, and
records what the server selects. It then offers each post-quantum group alone
to see which ones the server accepts. A site counts as having post-quantum key
exchange when the handshake a browser would get uses a post-quantum or hybrid
group.

**Repositories.** y2q scans a clone of the default branch for keys,
certificates, server settings, API calls and dependencies that use RSA,
Diffie-Hellman or elliptic curves. Findings in tests, documentation, examples
and benchmarks are left out of the counts, and vendored code is not scanned.

## Where the lists come from

- **Websites:** the [Tranco](https://tranco-list.eu) ranking, which combines
  several popularity lists and is made for research that needs to be repeated.
  The list id is recorded in every result file. The global set is the first
  1,000 domains; each country set is the first 100 domains under that
  country's top-level domain. The sets are listed in [lists.toml](lists.toml);
  the published December run covered the global and `.tr` sets.
- **Repositories:** the 20 most starred repositories on GitHub for each of
  Python, JavaScript, TypeScript, Go and Java, as GitHub's search returns them
  on the day of the run. The commit that was scanned is recorded.

## Reading the numbers

- Tranco ranks domains, not websites. Many high-ranked domains are
  infrastructure (`gtld-servers.net`, `akamaiedge.net`) and serve nothing on
  port 443. When a bare domain does not answer, `www.` is tried. Percentages
  are of the domains that answered.
- A domain is measured once, from one network, at one time. Large sites serve
  different regions from different stacks; another vantage point can see
  another answer.
- "The 100 highest-ranked `.tr` domains" is not the same as "the sites people
  in Türkiye visit most", which would include many `.com` domains.
- The most starred repositories include reading lists and tutorials with no
  code to speak of. They are kept, because dropping them would be a judgment
  call; they show up as zeros.
- Repository findings come from rules that match one line at a time. They miss
  algorithm names passed through variables, and they cannot tell a library
  that implements an algorithm from a program that uses it: `nodejs/node` and
  `golang/go` rank high because they *are* the cryptography libraries.
- Being on this list is not an accusation. A site with classical key exchange
  today is where almost every site was two years ago, and RSA and elliptic
  curves are not broken.

## Load on the sites measured

One handshake and at most a dozen ClientHello messages per domain, each on its
own connection, closed immediately. No HTTP request is sent. That is in the
range of what a browser opening the page does.

## Checking the measurement

For the first run, results were compared by hand with OpenSSL 3.6
(`openssl s_client -groups ...`):

- 10 randomly chosen domains reported as lacking TLS 1.3: all 10 refused a
  TLS 1.3-only handshake and negotiated TLS 1.2
- 8 randomly chosen domains reported as classical-only: all 8 rejected a
  handshake offering only post-quantum groups
- Google's acceptance of pure ML-KEM-1024 next to X25519MLKEM768: confirmed
- The 50 domains that failed for reasons other than DNS were scanned again a
  few at a time: 49 failed the same way, so failures are not caused by the
  scan's own concurrency. The script now makes that second pass itself

Every one of the 92 urgent repository findings of the first run was read by
hand. Real uses were reported correctly; the rest were type declarations,
function definitions, benchmark and fuzzing directories, vendored test keys,
expired certificates and one PEM label in a parser's source. Each of those
became a fix in y2q before the published run.

The run with 0.1.0-rc.1 had 44 urgent findings. Repeating it with 0.1.0,
which added rules for C and reads Java keystores, gave three new ones, read
by hand like the rest. Two were false positives and became fixes before the
published run: an OpenSSL fallback under `#elif` reported as turning TLS 1.3
off ([#22](https://github.com/beydemirfurkan/y2q/pull/22)), and SHA-1 on a
self-signed Android signing key called weak today
([#21](https://github.com/beydemirfurkan/y2q/pull/21)).

The published run, made with the 0.1.0 release, has 45 urgent findings: all
are real calls or real keys. 24 are Go's own cryptography library, 3 are keys
in traefik's `integration/` test directory, which y2q does not recognise as
tests, 3 are performance scripts, and 15 are application code that encrypts or
agrees on keys with RSA or elliptic curves.

Of the 229 domains that did not answer, 189 failed because the name does not
resolve: infrastructure domains with no web address. Four ended with an `internal_error` alert from the server; OpenSSL 3.5
gets the same alert from them, with or without a server name.

## Running it again

```sh
cargo build --release

# Websites: needs the Tranco list (https://tranco-list.eu/top-1m.csv.zip)
python3 study/sites.py --tranco top-1m.csv --list-id <id> --out study/data/<date>

# Repositories: needs git and an authenticated gh; clones are deleted as it goes
python3 study/repos.py --out study/data/<date> --work /tmp/y2q-study

python3 study/summarize.py study/data/<date>
```

The scripts use only the Python standard library.
