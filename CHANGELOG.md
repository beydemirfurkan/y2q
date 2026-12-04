# Changelog

All notable changes to y2q. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org).

## 0.1.1 - 2026-12-04

No change to what y2q reports; the binaries are built from the same code.

### Changed

- The GitHub Action is named "y2q post-quantum scan", so it can be listed
  on the GitHub Marketplace: a GitHub account already uses the name "y2q".
  Workflows refer to it by repository (`beydemirfurkan/y2q@v0.1.1`), so
  nothing changes for them.
- `cargo install y2q` installs from crates.io. ([#43])

### Added

- [The post-quantum web](https://beydemirfurkan.github.io/y2q/): the website
  measurement repeats every Monday, by country, with a badge for every
  domain, and the December report. ([#27], [#28])
- Issue forms, a pull request template and a code of conduct. ([#29])

## 0.1.0 - 2026-12-04

The first stable release.

### What y2q does

- **Endpoints.** TLS: the key exchange group a browser-like handshake
  negotiates, every post-quantum group the server accepts, the TLS version
  and the certificate chain, down to SSL 3.0. Directly, or after STARTTLS for
  SMTP, IMAP, POP3, LDAP, PostgreSQL, XMPP and FTP. SSH: key exchange and host
  key algorithms. Each endpoint gets a score from 0 to 100.
- **Files.** Keys and certificates (PEM, DER, OpenSSH, certificate requests,
  Java keystores), server settings (OpenSSH, nginx, Apache httpd, HAProxy),
  cryptography API calls in Python, JavaScript/TypeScript, Go, Java/Kotlin,
  Rust, C/C++, C#, Ruby and PHP, and dependency manifests for npm, PyPI, Go,
  Cargo, Maven, Gradle and NuGet.
- **Output.** Text, JSON, SARIF 2.1.0 and a CycloneDX 1.6 cryptographic bill
  of materials. Baselines for CI, a GitHub Action, a container image, an MCP
  server and an Agent Skill.

### Changed since 0.1.0-rc.1

- **Exit status 2 when any target cannot be scanned**, not only when none
  could. An unreachable endpoint used to pass `--fail-under` when other
  targets were fine. ([#10])
- Endpoint score and findings come from one verdict, so they cannot disagree.
  ([#12])
- Baselines that cover several directories match each finding within its own
  directory. Older baseline files still load. ([#16])

### Added since 0.1.0-rc.1

- TLS 1.0 and 1.1 servers, RSA key transport, CBC, RC4 and 3DES-only servers
  get a report instead of an error. ([#13])
- STARTTLS: `smtp://`, `imap://`, `pop3://`, `ldap://`, `postgres://`
  ([#13]), `xmpp://` and `ftp://` ([#18]); `smtps://`, `imaps://`,
  `pop3s://`, `ldaps://`, `ftps://` for implicit TLS.
- `--sni NAME` to scan a host name at a given address. ([#13])
- Certificate signing requests, Java keystores, encrypted PKCS#8 keys and
  PKCS#12 files. ([#14])
- `y2q:ignore` on a line, or the line above it, leaves that line out of the
  counts. ([#14])
- Files that were too large or unreadable are counted; UTF-16 files are read.
  ([#14])
- Rules for Rust, C/C++ (OpenSSL), C#, Ruby and PHP; Maven, Gradle and NuGet
  manifests. ([#15])
- The MCP server runs scans beside other requests and honours
  `notifications/cancelled`. ([#17])

### Fixed since 0.1.0-rc.1

- `ssl_ecdh_curve auto;` was reported as classical key exchange. ([#11])
- Manifests were read without regard to their sections: a Cargo feature
  named `ecdsa` counted as a dependency. ([#11])
- A comment mentioning ML-KEM made the file's classical key exchange look
  like half of a hybrid. Docstrings and block comments are skipped. ([#11])
- A certificate signed with an algorithm y2q does not know is no longer
  called quantum-vulnerable. ([#14])
- SARIF locations on Windows. ([#9])
- A host name that does not resolve reads the same on every system, not in
  the language of Windows. ([#20])
- A self-signed certificate signed with SHA-1, such as an Android signing key,
  is no longer called weak today. ([#21])
- OpenSSL fallbacks for builds without TLS 1.3, under `#elif`, `#else` or a
  version check, are no longer reported as turning TLS 1.3 off. Rules can set
  `unless_previous`. ([#22])

[#9]: https://github.com/beydemirfurkan/y2q/pull/9
[#10]: https://github.com/beydemirfurkan/y2q/pull/10
[#11]: https://github.com/beydemirfurkan/y2q/pull/11
[#12]: https://github.com/beydemirfurkan/y2q/pull/12
[#13]: https://github.com/beydemirfurkan/y2q/pull/13
[#14]: https://github.com/beydemirfurkan/y2q/pull/14
[#15]: https://github.com/beydemirfurkan/y2q/pull/15
[#16]: https://github.com/beydemirfurkan/y2q/pull/16
[#17]: https://github.com/beydemirfurkan/y2q/pull/17
[#18]: https://github.com/beydemirfurkan/y2q/pull/18
[#20]: https://github.com/beydemirfurkan/y2q/pull/20
[#21]: https://github.com/beydemirfurkan/y2q/pull/21
[#22]: https://github.com/beydemirfurkan/y2q/pull/22
[#27]: https://github.com/beydemirfurkan/y2q/pull/27
[#28]: https://github.com/beydemirfurkan/y2q/pull/28
[#29]: https://github.com/beydemirfurkan/y2q/pull/29
[#43]: https://github.com/beydemirfurkan/y2q/pull/43

## 0.1.0-rc.1 - 2026-12-03

The first release candidate.
