# y2q

Find where you still rely on RSA and elliptic curves, and what to move first.

y2q is an inventory tool for the post-quantum migration. Point it at a TLS or SSH
endpoint and it reports which key exchange and signature algorithms are in use,
which of them a quantum computer would break, and what to change first.

RSA is not broken. There is no public evidence that it is. y2q is not an alarm;
it is a way to answer "how ready are we?" with a number.

## Status

Early development. Network scanning (TLS and SSH) works; file and source code
scanning are next.

## Usage

```sh
y2q example.com            # TLS on port 443
y2q example.com:8443       # TLS on another port
y2q ssh://example.com      # SSH on port 22
y2q -f hosts.txt           # many endpoints, one per line
y2q -v example.com         # every finding, including those that need no action
y2q --json example.com     # machine-readable output
y2q --fail-under 70 example.com   # exit code 1 if the score is below 70
```

y2q sends one TLS handshake and a few ClientHello messages, or reads an SSH
server's algorithm list, then disconnects. It never logs in and never sends
application data.

## Build

```sh
cargo build --release
./target/release/y2q example.com
```

## How the score works

See [docs/scoring.md](docs/scoring.md).

## License

Apache-2.0
