#!/usr/bin/env python3
"""Turns the study's raw results into the tables in summary.md.

    python3 study/summarize.py study/data/2026-12-04
"""

import collections
import json
import pathlib
import sys

PQ_KEY_EXCHANGE = 70  # y2q's full key exchange score


def share(part, whole):
    return f"{part} ({part / whole:.0%})" if whole else "0"


def sites_section(title, document, listing):
    sites = document["sites"]
    answered = [s for s in sites if "error" not in s]
    n = len(answered)
    post_quantum = [s for s in answered if s["key_exchange_score"] == PQ_KEY_EXCHANGE]
    tls13 = [s for s in answered if s["tls13"]]
    keys = collections.Counter(s["certificate_key"] for s in answered)
    pq_certificates = [s for s in answered if s["score"] == 100]
    lines = [
        f"## {title}",
        "",
        f"{len(sites)} domains, {n} answered TLS on port 443.",
        "",
        "| | Sites | |",
        "|---|---:|---|",
        f"| Post-quantum key exchange | {len(post_quantum)} | {len(post_quantum) / n:.0%} |",
        f"| Classical key exchange, TLS 1.3 | {len(tls13) - len(post_quantum)} | {(len(tls13) - len(post_quantum)) / n:.0%} |",
        f"| No TLS 1.3 | {n - len(tls13)} | {(n - len(tls13)) / n:.0%} |",
        f"| Post-quantum certificate | {len(pq_certificates)} | {len(pq_certificates) / n:.0%} |",
        "",
        "Certificate keys: " + ", ".join(f"{name} {count}" for name, count in keys.most_common()) + ".",
        "",
    ]
    if listing:
        lines += ["| Rank | Domain | Score | Key exchange | Certificate key |", "|---:|---|---:|---|---|"]
        for s in sites:
            if "error" in s:
                lines.append(f"| {s['rank']} | {s['domain']} | | no answer | |")
            else:
                lines.append(f"| {s['rank']} | {s['domain']} | {s['score']} | {s['group']} | {s['certificate_key']} |")
        lines.append("")
    else:
        lines += ["| Rank | Answered | Post-quantum key exchange |", "|---|---:|---:|"]
        for low, high in ((1, 100), (101, 500), (501, 1000)):
            band = [s for s in answered if low <= s["rank"] <= high]
            pq = [s for s in band if s["key_exchange_score"] == PQ_KEY_EXCHANGE]
            lines.append(f"| {low}-{high} | {len(band)} | {share(len(pq), len(band))} |")
        lines.append("")
    return lines


def repositories_section(document):
    repositories = [r for r in document["repositories"] if "error" not in r]
    failed = [r for r in document["repositories"] if "error" in r]
    with_now = [r for r in repositories if r["act_now"]]
    with_any = [r for r in repositories if r["act_now"] or r["plan"]]
    with_pq = [r for r in repositories if r["post_quantum"]]
    algorithms = collections.Counter()
    for r in repositories:
        for finding in r["findings"]:
            algorithms[(finding["urgency"], finding["algorithm"])] += 1
    lines = [
        "## Open source repositories",
        "",
        f"{len(repositories)} repositories scanned" + (f", {len(failed)} could not be cloned" if failed else "") + ". Counts leave out tests, documentation and examples.",
        "",
        "| | Repositories |",
        "|---|---:|",
        f"| Any quantum-vulnerable public-key cryptography | {share(len(with_any), len(repositories))} |",
        f"| Key exchange, encryption or settings to act on now | {share(len(with_now), len(repositories))} |",
        f"| Some post-quantum cryptography already | {share(len(with_pq), len(repositories))} |",
        "",
        "Most common, act now: " + ", ".join(f"{a} {c}" for (u, a), c in algorithms.most_common() if u == "now")[:400] + ".",
        "",
        "Most common, plan: " + ", ".join(f"{a} {c}" for (u, a), c in algorithms.most_common() if u == "plan")[:400] + ".",
        "",
        "| Repository | Language | Files | Act now | Plan | Post-quantum |",
        "|---|---|---:|---:|---:|---:|",
    ]
    for r in sorted(repositories, key=lambda r: (-r["act_now"], -r["plan"], r["repository"])):
        lines.append(f"| {r['repository']} | {r['language']} | {r['files_scanned']} | {r['act_now']} | {r['plan']} | {r['post_quantum']} |")
    lines.append("")
    return lines


def main():
    data = pathlib.Path(sys.argv[1])
    world = json.loads((data / "sites-global.json").read_text(encoding="utf-8"))
    turkey = json.loads((data / "sites-tr.json").read_text(encoding="utf-8"))
    lines = [
        f"# Results, {data.name}",
        "",
        f"Measured with {world['tool']}. Sites come from Tranco list {world['tranco_list']}. Method: [../../README.md](../../README.md).",
        "",
    ]
    lines += sites_section("The 1,000 highest-ranked domains", world, listing=False)
    lines += sites_section("The 100 highest-ranked .tr domains", turkey, listing=True)
    repositories = data / "repositories.json"
    if repositories.exists():
        lines += repositories_section(json.loads(repositories.read_text(encoding="utf-8")))
    (data / "summary.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"wrote {data / 'summary.md'}")


if __name__ == "__main__":
    main()
