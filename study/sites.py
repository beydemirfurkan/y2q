#!/usr/bin/env python3
"""Measures post-quantum readiness of the most visited websites.

Takes a Tranco ranking and scans, with y2q, the lists in study/lists.toml:
the highest-ranked domains, and the highest-ranked domains of each country.
Writes one compact record per domain, in sites-<list>.json.

    python3 study/sites.py --tranco top-1m.csv --list-id 94LZ2 --out study/data/2026-12-04

Each domain costs the server one TLS handshake and a handful of ClientHello
messages, about what a browser opening the page sends.
"""

import argparse
import json
import pathlib
import subprocess
import tempfile
import tomllib

LISTS = pathlib.Path(__file__).with_name("lists.toml")


def load_lists(path):
    """The lists to measure: id, display name, size and domain suffix."""
    with open(path, "rb") as file:
        lists = tomllib.load(file)["list"]
    for entry in lists:
        entry.setdefault("suffix", "." + entry["id"])
    return lists


def scan(y2q, hosts, jobs, timeout):
    """Runs y2q over the hosts and returns its report for each, by host."""
    if not hosts:
        return {}
    with tempfile.TemporaryDirectory() as tmp:
        listing = pathlib.Path(tmp, "hosts.txt")
        output = pathlib.Path(tmp, "report.json")
        listing.write_text("\n".join(hosts) + "\n", encoding="utf-8")
        subprocess.run(
            [y2q, "-f", str(listing), f"--json={output}", "--jobs", str(jobs), "--timeout", str(timeout)],
            stdout=subprocess.DEVNULL,
            check=False,
        )
        report = json.loads(output.read_text(encoding="utf-8"))
    return {target["target"].rsplit(":", 1)[0]: target for target in report["targets"]}


def record(rank, domain, host, target):
    """The fields the study uses, out of y2q's report for one endpoint."""
    row = {"rank": rank, "domain": domain}
    if target is None or "error" in target:
        row["error"] = (target or {}).get("error", "not scanned")
        return row
    tls = target["tls"]
    leaf = tls["certificates"][0] if tls["certificates"] else None
    group = tls.get("selected_group")
    row.update(
        host=host,
        score=target["score"]["total"],
        key_exchange_score=target["score"]["key_exchange"],
        tls13=tls["tls13"],
        version=tls.get("version"),
        group=group["name"] if group else None,
        group_quantum=group["quantum"] if group else None,
        pq_groups=tls["pq_groups"],
        certificate_key=leaf["key"]["name"] if leaf else None,
        certificate_signature=leaf["signature"]["name"] if leaf else None,
    )
    return row


def measure(y2q, ranked, jobs, timeout):
    """Scans each domain, falling back to www. when the bare domain does not answer."""
    domains = [domain for _, domain in ranked]
    first = scan(y2q, domains, jobs, timeout)
    failed = [d for d in domains if "error" in first.get(d, {"error": ""})]
    second = scan(y2q, [f"www.{d}" for d in failed], jobs, timeout)
    # One more try, a few at a time, for failures that may have been the network's.
    answered = set(d for d in domains if d not in failed) | set(d for d in failed if "error" not in second.get(f"www.{d}", {"error": ""}))
    unlucky = [d for d in failed if d not in answered and "resolve" not in first.get(d, {}).get("error", "")]
    third = scan(y2q, unlucky, 4, timeout)
    rows = []
    for rank, domain in ranked:
        target, host = first.get(domain), domain
        for candidate, name in ((second.get(f"www.{domain}"), f"www.{domain}"), (third.get(domain), domain)):
            if candidate is not None and "error" not in candidate:
                target, host = candidate, name
        rows.append(record(rank, domain, host, target))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--tranco", required=True, help="Tranco top-1m.csv")
    parser.add_argument("--list-id", required=True, help="Tranco list id, for the record")
    parser.add_argument("--out", required=True, help="directory for the results")
    parser.add_argument("--y2q", default="target/release/y2q")
    parser.add_argument("--lists", default=str(LISTS), help="the lists to measure")
    parser.add_argument("--only", help="measure only these list ids, comma separated")
    parser.add_argument("--jobs", type=int, default=32)
    parser.add_argument("--timeout", type=int, default=8)
    args = parser.parse_args()

    ranking = []
    with open(args.tranco, encoding="utf-8") as lines:
        for line in lines:
            rank, _, domain = line.strip().partition(",")
            if domain:
                ranking.append((int(rank), domain))
    wanted = set(args.only.split(",")) if args.only else None
    lists = {
        entry["id"]: [ranked for ranked in ranking if ranked[1].endswith(entry["suffix"])][: entry["size"]]
        for entry in load_lists(args.lists)
        if wanted is None or entry["id"] in wanted
    }

    version = subprocess.run([args.y2q, "--version"], capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name, ranked in lists.items():
        rows = measure(args.y2q, ranked, args.jobs, args.timeout)
        document = {"tranco_list": args.list_id, "tool": version, "sites": rows}
        (out / f"sites-{name}.json").write_text(json.dumps(document, indent=1) + "\n", encoding="utf-8")
        answered = sum(1 for row in rows if "error" not in row)
        print(f"{name}: {answered} of {len(rows)} answered")


if __name__ == "__main__":
    main()
