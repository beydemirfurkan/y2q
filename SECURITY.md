# Security

## Reporting a vulnerability

Please report security problems privately: on the repository's **Security**
tab, choose **Report a vulnerability**. Do not open a public issue.

You should get a reply within three working days. Once a fix is released the
report is credited to you, unless you would rather it was not.

## What counts

- y2q crashing, hanging or using unbounded memory on input a server or a file
  controls: a handshake reply, an SSH banner, a certificate, a key file
- y2q reporting a quantum-vulnerable setup as post-quantum
- Anything that lets a scanned endpoint or file make y2q write, execute or send
  something it should not

## What y2q does on the network

y2q connects only to the endpoints it is given. It completes one TLS handshake
and sends a few ClientHello messages, or reads an SSH server's algorithm list,
then disconnects. It does not log in, does not send application data and does
not validate certificates, because it reads them rather than trusts them. It
makes no other connections: no telemetry, no update checks.
