# How to read the results

Endpoints get a score; files and source code get an inventory. Both use the
same three urgency labels.

## Endpoint score

Every endpoint gets a score from 0 to 100. It answers one question: how much of
what this endpoint does today would survive a large quantum computer?

RSA and elliptic curves are not broken today. The score measures preparation,
not present danger.

### The three parts

| Part | Points | Why this weight |
|---|---|---|
| Key exchange | 70 | The only part exposed today. Traffic recorded now can be decrypted later, once a quantum computer exists ("harvest now, decrypt later"). |
| Authentication | 20 | Signatures can only be forged at the time of an attack. Nothing recorded today is affected, so this can wait for a planned migration. |
| Protocol | 10 | Post-quantum key exchange needs a current protocol version. |

#### Key exchange (70)

| TLS | SSH | Points |
|---|---|---|
| A handshake that offers X25519MLKEM768 first, as current browsers do, completes with a post-quantum or hybrid group | The server offers at least one post-quantum or hybrid method | 70 |
| The server accepts a post-quantum group when offered alone, but picks a classical one otherwise | n/a | 45 |
| Classical only | Classical only | 0 |

In SSH the client's preference decides, so offering a post-quantum method is
enough: OpenSSH clients from 9.0 on choose it by default.

A server without TLS 1.3 scores 0 here: post-quantum groups exist only in TLS
1.3. y2q still reads such servers down to SSL 3.0, RSA key transport and
CBC-only suites included, to report the version, key exchange and certificate.

#### Authentication (20)

| Certificate (TLS) or host key (SSH) | Points |
|---|---|
| Post-quantum signature (ML-DSA, SLH-DSA) | 20 |
| Classical and sound today (RSA 2048 bits or more, ECDSA, Ed25519, with SHA-2) | 10 |
| Weak today (RSA under 2048 bits, MD5 or SHA-1 signatures, DSA or SHA-1 RSA host keys only) | 0 |

#### Protocol (10)

| TLS | SSH | Points |
|---|---|---|
| TLS 1.3 available | Protocol 2.0 only | 10 |
| TLS 1.2 or older only | Protocol 1 still accepted | 0 |

### Reading the score

- **90** is the best most public endpoints can reach today: post-quantum key
  exchange with a classical certificate. Recorded traffic is protected.
- **100** needs post-quantum certificates or host keys, which are only starting
  to become available.
- **20** is a typical modern endpoint that has not enabled post-quantum key
  exchange yet. Usually one configuration change away from 90.

When several endpoints are scanned, the summary shows the mean score and how
many endpoints already have post-quantum key exchange.

## Urgency labels

- **act now**: exposed to harvest-now-decrypt-later, or weak even without a
  quantum computer.
- **plan**: quantum-vulnerable, but nothing recorded today is at risk. NIST IR
  8547 deprecates these algorithms after 2030 and disallows them after 2035.
- **ok**: nothing to do.

## Files and source code

A directory does not get a score: a number would depend more on how much code
there is than on how exposed it is. y2q counts occurrences instead.

| Label | What lands here |
|---|---|
| act now | Key exchange and public-key encryption (ECDH, X25519, Diffie-Hellman, RSA encryption), and server settings that leave out post-quantum key exchange or TLS 1.3. Also anything weak today: RSA under 2048 bits, DSA, MD5 or SHA-1 signatures. |
| plan | Signatures, stored keys, certificates and dependencies that use RSA or elliptic curves. |
| ok | Post-quantum and hybrid algorithms already in place. |

Three things keep the counts honest:

- Occurrences under test, documentation, example and benchmark paths are
  listed separately and not counted. Vendored code (`vendor`, `node_modules`,
  `third_party`, `deps`) and type declaration files are not scanned.
- A weak certificate that has expired is listed under "plan": it can no
  longer authenticate anything.
- A classical key exchange in a file that also uses a post-quantum KEM is
  treated as the classical half of a hybrid: it is listed under "plan" with low
  confidence and a note to check that it is never used alone.
- Source rules match API calls and identifiers one line at a time. They do not
  follow data flow, so algorithm names passed through variables are missed.
  Each occurrence carries a confidence level and the line it came from.

`--fail-on now` makes y2q exit with status 1 when a directory has "act now"
occurrences; `--fail-on plan` also counts "plan".

## What y2q sends

For TLS, one complete handshake and up to five ClientHello messages that ask
which key exchange groups the server accepts. For SSH, a version banner; y2q
reads the server's algorithm list and disconnects. No application data is sent
and no login is attempted.
