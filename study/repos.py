#!/usr/bin/env python3
"""Takes inventory of public-key cryptography in popular open source repositories.

Picks the most starred repositories on GitHub for each language y2q has rules
for, clones each at its default branch, scans it with y2q and keeps the
findings that count: outside tests, documentation and examples.

    python3 study/repos.py --out study/data/2026-12-04 --work /tmp/y2q-study

Needs git and an authenticated gh. A clone is deleted as soon as it is scanned.
"""

import argparse
import concurrent.futures
import json
import pathlib
import shutil
import subprocess

LANGUAGES = ["Python", "JavaScript", "TypeScript", "Go", "Java"]


def most_starred(language, count):
    query = f"search/repositories?q=language:{language}&sort=stars&order=desc&per_page={count}"
    found = json.loads(subprocess.run(["gh", "api", query], capture_output=True, text=True, encoding="utf-8", check=True).stdout)
    return [
        {"repository": item["full_name"], "language": language, "stars": item["stargazers_count"]}
        for item in found["items"]
    ]


def inventory(y2q, work, entry):
    clone = work / entry["repository"].replace("/", "__")
    shutil.rmtree(clone, ignore_errors=True)
    if clone.exists():
        # Windows cannot always delete paths over 260 characters.
        raise SystemExit(f"{clone} is left from an earlier run; delete it or pass a new --work")
    try:
        subprocess.run(
            # Some repositories have paths longer than Windows allows by default.
            ["git", "-c", "core.longpaths=true", "clone", "--quiet", "--depth", "1",
             f"https://github.com/{entry['repository']}", str(clone)],
            check=True,
            capture_output=True,
            timeout=1800,
        )
        commit = subprocess.run(
            ["git", "-C", str(clone), "rev-parse", "HEAD"], capture_output=True, text=True, encoding="utf-8", check=True
        ).stdout.strip()
        # Paths in the report are relative to the directory y2q is given.
        report = json.loads(subprocess.run([y2q, "--json", "."], cwd=clone, capture_output=True, text=True, encoding="utf-8").stdout)
        files = report["targets"][0]["files"]
        counted = [o for o in files["occurrences"] if not o["in_tests"] and o["urgency"] != "ok"]
        entry.update(
            commit=commit,
            files_scanned=files["files_scanned"],
            act_now=sum(1 for o in counted if o["urgency"] == "now"),
            plan=sum(1 for o in counted if o["urgency"] == "plan"),
            post_quantum=sum(1 for o in files["occurrences"] if not o["in_tests"] and o["urgency"] == "ok"),
            in_tests=sum(1 for o in files["occurrences"] if o["in_tests"]),
            findings=[
                {key: o[key] for key in ("urgency", "rule", "usage", "algorithm", "path", "line", "evidence") if key in o}
                for o in counted
            ],
        )
    except (subprocess.SubprocessError, ValueError, KeyError) as error:
        entry["error"] = str(error)[:200]
    finally:
        shutil.rmtree(clone, ignore_errors=True)
    return entry


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", required=True, help="directory for the results")
    parser.add_argument("--work", required=True, help="scratch directory for clones")
    parser.add_argument("--y2q", default="target/release/y2q")
    parser.add_argument("--per-language", type=int, default=20)
    parser.add_argument("--jobs", type=int, default=3)
    args = parser.parse_args()

    y2q = str(pathlib.Path(args.y2q).resolve())
    work = pathlib.Path(args.work)
    work.mkdir(parents=True, exist_ok=True)
    entries = [entry for language in LANGUAGES for entry in most_starred(language, args.per_language)]

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        done = []
        for entry in pool.map(lambda e: inventory(y2q, work, e), entries):
            done.append(entry)
            status = entry.get("error") or f"{entry['act_now']} act now, {entry['plan']} plan"
            print(f"{len(done):3}/{len(entries)} {entry['repository']}: {status}", flush=True)

    version = subprocess.run([y2q, "--version"], capture_output=True, text=True, encoding="utf-8", check=True).stdout.strip()
    out = pathlib.Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "repositories.json").write_text(json.dumps({"tool": version, "repositories": done}, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
