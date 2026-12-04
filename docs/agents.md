# Using y2q from an AI agent

y2q is built to be run by a coding agent as much as by a person: it needs no
configuration, never prompts, prints JSON on request, and every finding names
a file and line and, where y2q knows it, the fix.

There are three ways to connect one.

## 1. The command line

For any agent that can run a command (Claude Code, Codex, Cursor and others):

```sh
y2q --json .
y2q --json example.com ssh://example.com
```

A prompt that works as it is:

> Run `y2q --json .` and read the findings. Fix the ones with urgency `now`
> that are server settings. For `now` findings in code, propose a migration to
> hybrid key exchange and wait for my answer. List the `plan` findings without
> changing them. Run y2q again and show me the counts before and after.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Scanned. Findings alone do not change the exit code. |
| 1 | A gate failed: `--fail-on now`, `--fail-on plan` or `--fail-under N`. |
| 2 | A target could not be scanned, or the arguments were wrong. The reason is on standard error, and each failed target carries its `error` in the report. |

### The JSON report

```json
{
  "tool": { "name": "y2q", "version": "0.1.0" },
  "summary": {
    "targets": 2,
    "scanned": 2,
    "score": 20,
    "pq_key_exchange": 0,
    "inventory": { "files_scanned": 27, "act_now": 10, "plan": 22, "in_tests": 1 }
  },
  "targets": [
    {
      "target": "github.com:443",
      "protocol": "tls",
      "score": { "total": 20, "key_exchange": 0, "authentication": 10, "protocol": 10 },
      "tls": {
        "tls13": true,
        "version": "TLS 1.3",
        "cipher_suite": "TLS13_AES_128_GCM_SHA256",
        "selected_group": { "name": "x25519", "quantum": "vulnerable" },
        "pq_groups": [],
        "certificates": [
          {
            "subject": "github.com",
            "issuer": "Sectigo Public Server Authentication CA DV E36",
            "not_after": "2027-01-27T23:59:59Z",
            "key": { "name": "ECDSA P-256", "quantum": "vulnerable" },
            "signature": { "name": "ecdsa-with-SHA256", "quantum": "vulnerable" }
          }
        ]
      },
      "findings": [
        {
          "id": "tls.kex.classical",
          "area": "key_exchange",
          "urgency": "now",
          "title": "Key exchange is not post-quantum",
          "detail": "Sessions use x25519. ...",
          "evidence": "handshake completed with x25519; no post-quantum group accepted",
          "fix": "Enable the hybrid group X25519MLKEM768. ..."
        }
      ]
    },
    {
      "target": ".",
      "protocol": "files",
      "files": {
        "files_scanned": 27,
        "occurrences": [
          {
            "rule": "config.nginx.ssl-ecdh-curve",
            "usage": "configuration",
            "algorithm": "classical key exchange",
            "quantum": "vulnerable",
            "urgency": "now",
            "confidence": "high",
            "path": "deploy/nginx/site.conf",
            "line": 4,
            "in_tests": false,
            "evidence": "ssl_ecdh_curve X25519:prime256v1;",
            "fix": "Put X25519MLKEM768 at the front of the list (it needs OpenSSL 3.5 or newer), or drop the setting to use the library's defaults."
          }
        ]
      }
    }
  ]
}
```

| Field | Values |
|---|---|
| `protocol` | `tls`, `ssh`, `files` |
| `urgency` | `now`, `plan`, `ok` |
| `quantum` | `vulnerable`, `hybrid`, `post_quantum`, `unknown` |
| `confidence` | `high`, `medium`, `low` |
| `usage` | `key_exchange`, `encryption`, `signature`, `key_generation`, `stored_key`, `certificate`, `configuration`, `dependency` |

- A target that could not be scanned has `error` and nothing else;
  `summary.failed` counts them, and is left out when it is zero.
- `files.files_skipped`, `files.suppressed` and `files.omitted`, when present,
  count files too large or unreadable to scan, occurrences marked
  `y2q:ignore`, and occurrences the MCP server left out to keep a reply short.
- A STARTTLS endpoint is named with its scheme: `smtp://mx.example.com:25`.
- An SSH endpoint has `ssh` in place of `tls`: the `banner`, and `kex` and
  `host_keys` as lists of `{ "name", "quantum" }` in the server's order.
- `summary.score` is the mean of the endpoint scores; `summary.inventory` is
  there when at least one target is a path.
- `in_tests: true` marks occurrences under tests, documentation and examples.
  They are in the list but not in the counts.
- `score` is explained in [scoring.md](scoring.md).

Until 1.0, fields may be added in any release. A field that is renamed or
removed is named in the release notes.

## 2. The MCP server

For clients without a shell, y2q is also a
[Model Context Protocol](https://modelcontextprotocol.io) server on standard
input and output:

```sh
y2q mcp
```

It offers one read-only tool, `scan`, with these arguments:

| Argument | |
|---|---|
| `targets` | Required. Hosts (`example.com`, `ssh://host`, `smtp://mx.example.com`) and absolute paths. At most 50. |
| `include_tests` | Also return findings in tests, documentation and examples. Default false. |
| `limit` | Most file findings for each target, most urgent first. Default 100; the rest are counted in `omitted`. |

The result is the JSON report above, without findings that need no action.
Several scans can run at once; replies come back as each finishes, and a
scan cancelled with `notifications/cancelled` is not answered.

Claude Code:

```sh
claude mcp add y2q -- y2q mcp
```

Clients configured with a JSON file:

```json
{
  "mcpServers": {
    "y2q": { "command": "y2q", "args": ["mcp"] }
  }
}
```

Without installing, through the container image (paths must then be mounted):

```json
{
  "mcpServers": {
    "y2q": { "command": "docker", "args": ["run", "-i", "--rm", "ghcr.io/beydemirfurkan/y2q", "mcp"] }
  }
}
```

The server speaks protocol revision 2026-07-28 and, for older clients, the
revisions that open with an `initialize` handshake, back to 2024-11-05. To scan
a host that is itself named `mcp`, write `y2q mcp:443`.

## 3. The skill

[`skills/y2q`](../skills/y2q/SKILL.md) teaches an agent the whole loop: scan,
read the result, fix what is safe to fix, leave the rest, scan again. It
follows the Agent Skills format that Claude Code, Codex, Cursor and others read.

```sh
npx skills add beydemirfurkan/y2q
```

## What an agent should not conclude

- A finding is not a vulnerability report. RSA and elliptic curves are not
  broken; `now` means traffic recorded today could be decrypted years from now.
- `plan` findings need no change today. Most wait on certificate authorities
  and libraries.
- Source code rules read one line at a time. An empty result means no known
  API call was found, not that the code uses no public-key cryptography.
