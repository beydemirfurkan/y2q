# Writing a source code rule

Rules live in `rules/*.toml`, one file per language. A rule is a regular
expression tied to an algorithm and what it is used for.

```toml
[[rule]]
id = "python.cryptography.ecdh"
pattern = '''\bec\.ECDH\s*\('''
algorithm = "ECDH"
usage = "key_exchange"
confidence = "high"
example = "shared = private_key.exchange(ec.ECDH(), peer_public_key)"
```

| Field | Meaning |
|---|---|
| `id` | Unique, starts with the file name: `python.`, `go.`, ... |
| `pattern` | A [Rust regex](https://docs.rs/regex/latest/regex/#syntax), matched against one line at a time. Comment lines, block comments and Python docstrings are skipped. |
| `algorithm` | What the report shows. Keep it short. |
| `usage` | `key_exchange`, `encryption`, `signature`, `key_generation` or `configuration`. Decides the urgency: key exchange, encryption and configuration are "act now", the rest "plan". |
| `confidence` | `high` for a specific API call, `medium` for an identifier that usually means this, `low` for a hint. |
| `example` | A line the pattern must match. Required. |
| `counter_example` | A similar line the pattern must not match. Optional. |
| `unless` | A pattern that cancels the match when it also matches the line. Optional. |
| `unless_previous` | A pattern that cancels the match when it matches the line of code above, such as `#elif`. Optional. |
| `quantum` | `post_quantum` or `hybrid` for rules that detect safe algorithms. Defaults to quantum-vulnerable. |

A rule file can also set `unless` at the top, next to `extensions`. It applies
to every rule in the file; the JavaScript rules use it to skip function
definitions and type declarations.

`cargo test` checks that every example matches, every counter-example does
not, ids are unique, and no example line is matched by two rules in any of
the file's extensions.

## Leaving a line out

A line that contains `y2q:ignore`, or the line right below such a comment, is
left out of the counts, for code, configuration, keys and manifests alike.
Say why next to the marker; the report counts ignored lines separately.

```python
# y2q:ignore the partner's HSM only takes RSA; tracked in SEC-142
key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
```

## Good rules

- Match the call, not the import. One use should give one occurrence.
- Prefer a rule that misses some cases over one that fires on unrelated code.
  A false alarm costs the reader more than a miss.
- Split by what the algorithm is used for. `rsa.EncryptOAEP` and
  `rsa.SignPSS` are different rules because their urgency differs.

## A new language

Add `rules/<language>.toml` with an `extensions` list at the top and register
the file in `RULE_FILES` in `src/files/code.rs`. If the language writes
comments differently from `//` and `/* */`, add it to `comments()` in the same
file.
