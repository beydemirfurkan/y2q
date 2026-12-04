#!/usr/bin/env python3
"""Builds the post-quantum web leaderboard: a static site from study runs.

    python3 site/build.py --run study/data/2026-12-04 --run runs/2026-12-07 --out _site

Each run directory holds sites-global.json and sites-tr.json as written by
study/sites.py, and may hold meta.json with "date" and "vantage". The newest
run fills the tables and the badges; every run adds a point to the trend.
Only the Python standard library is used.
"""

import argparse
import html
import json
import pathlib
import shutil

HERE = pathlib.Path(__file__).parent
SITE_URL = "https://beydemirfurkan.github.io/y2q/"
REPO_URL = "https://github.com/beydemirfurkan/y2q"

STATUSES = {
    # key: (label in the legend, badge message prefix, badge colour)
    "pq": ("Post-quantum key exchange", "post-quantum", "2f7d57"),
    "classical": ("TLS 1.3, classical key exchange", "classical", "c27c0e"),
    "old": ("No TLS 1.3", "no TLS 1.3", "b4372a"),
    "none": ("No answer on port 443", "no answer", "9aa3b2"),
}


def status(row):
    if "error" in row:
        return "none"
    if row.get("group_quantum") in ("hybrid", "post_quantum"):
        return "pq"
    return "classical" if row.get("tls13") else "old"


class Run:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        meta_file = self.path / "meta.json"
        meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {}
        self.date = meta.get("date", self.path.name)
        self.vantage = meta.get("vantage", "one network")
        self.lists = {}
        for name in ("global", "tr"):
            document = json.loads((self.path / f"sites-{name}.json").read_text(encoding="utf-8"))
            self.lists[name] = document
        self.tool = self.lists["global"].get("tool", "y2q")
        self.tranco = self.lists["global"].get("tranco_list", "")

    def sites(self, name):
        return self.lists[name]["sites"]

    def counts(self, name):
        counts = {key: 0 for key in STATUSES}
        for row in self.sites(name):
            counts[status(row)] += 1
        answered = len(self.sites(name)) - counts["none"]
        return counts, answered


def esc(text):
    return html.escape(str(text), quote=True)


def percent(part, whole):
    return f"{round(100 * part / whole)}%" if whole else "–"


def page(title, description, body, depth=0):
    root = "../" * depth
    template = (HERE / "page.html").read_text(encoding="utf-8")
    return (
        template.replace("{{title}}", esc(title))
        .replace("{{description}}", esc(description))
        .replace("{{root}}", root)
        .replace("{{repo}}", REPO_URL)
        .replace("{{body}}", body)
    )


def mosaic(run, name, label):
    cells = []
    for row in run.sites(name):
        key = status(row)
        detail = row.get("group") or row.get("error", "")
        cells.append(
            f'<a class="cell {key}" href="#{name}-{esc(row["domain"])}" tabindex="-1" '
            f'title="{row["rank"]}. {esc(row["domain"])}: {esc(detail)}"></a>'
        )
    counts, answered = run.counts(name)
    summary = (
        f"{label}: {counts['pq']} post-quantum, {counts['classical']} classical with TLS 1.3, "
        f"{counts['old']} without TLS 1.3, {counts['none']} no answer"
    )
    return f'<div class="mosaic mosaic-{name}" role="img" aria-label="{esc(summary)}">{"".join(cells)}</div>'


def legend(run, name):
    counts, _ = run.counts(name)
    items = "".join(
        f'<li><span class="swatch {key}"></span>{esc(STATUSES[key][0])} <span class="n">{counts[key]}</span></li>'
        for key in STATUSES
    )
    return f'<ul class="legend">{items}</ul>'


def table(run, name):
    rows = []
    for row in run.sites(name):
        key = status(row)
        domain = esc(row["domain"])
        if key == "none":
            cells = f'<td class="kx none" colspan="4">{esc(row.get("error", "no answer"))}</td>'
        else:
            host = "" if row.get("host") == row["domain"] else f' <span class="via">via {esc(row["host"])}</span>'
            cells = (
                f'<td class="kx {key}"><code>{esc(row.get("group") or "")}</code>{host}</td>'
                f'<td>{esc(row.get("version") or "")}</td>'
                f'<td>{esc(row.get("certificate_key") or "")}</td>'
                f'<td class="score">{row.get("score", "")}</td>'
            )
        rows.append(
            f'<tr id="{name}-{domain}" data-domain="{domain}"><td class="rank">{row["rank"]}</td>'
            f'<td class="domain"><code>{domain}</code></td>{cells}</tr>'
        )
    return (
        f'<table class="sites" data-list="{name}"><thead><tr><th class="rank">Rank</th><th>Domain</th>'
        "<th>Key exchange a browser gets</th><th>Protocol</th><th>Certificate key</th>"
        '<th class="score">Score</th></tr></thead>'
        f'<tbody>{"".join(rows)}</tbody></table>'
    )


def trend(runs):
    points = []
    for run in runs:
        global_counts, global_answered = run.counts("global")
        tr_counts, tr_answered = run.counts("tr")
        points.append((run.date, global_counts["pq"] / global_answered, tr_counts["pq"] / tr_answered))
    if len(points) < 2:
        return (
            '<p class="note">The site is measured again every Monday. The trend appears with the second run.</p>'
        )
    width, height, pad, left = 640, 220, 32, 48

    def x(i):
        return left + i * (width - left - pad) / (len(points) - 1)

    def y(share):
        return height - pad - share * (height - 2 * pad)

    lines = []
    for index, (css, label) in ((1, ("pq", "Top 1,000")), (2, ("tr", "Top 100 .tr"))):
        path = " ".join(f"{x(i):.1f},{y(p[index]):.1f}" for i, p in enumerate(points))
        last = points[-1][index]
        lines.append(f'<polyline class="line {css}" points="{path}"/>')
        lines.append(
            f'<text class="end {css}" x="{x(len(points) - 1) - 4:.1f}" y="{y(last) - 8:.1f}" '
            f'text-anchor="end">{label}: {round(100 * last)}%</text>'
        )
    grid = "".join(
        f'<line class="grid" x1="{left}" x2="{width - pad}" y1="{y(s):.1f}" y2="{y(s):.1f}"/>'
        f'<text class="axis" x="{left - 6}" y="{y(s) + 4:.1f}" text-anchor="end">{round(s * 100)}%</text>'
        for s in (0, 0.25, 0.5, 0.75, 1)
    )
    dates = (
        f'<text class="axis" x="{left}" y="{height - 8}">{esc(points[0][0])}</text>'
        f'<text class="axis" x="{width - pad}" y="{height - 8}" text-anchor="end">{esc(points[-1][0])}</text>'
    )
    label = "Share of answering domains with post-quantum key exchange, per weekly run"
    return (
        f'<svg class="trend" viewBox="0 0 {width} {height}" role="img" aria-label="{label}">'
        f"{grid}{''.join(lines)}{dates}</svg>"
    )


def badges(run, out):
    folder = out / "badge"
    folder.mkdir(parents=True, exist_ok=True)
    seen = set()
    for name in ("global", "tr"):
        for row in run.sites(name):
            if row["domain"] in seen:
                continue
            seen.add(row["domain"])
            key = status(row)
            message = STATUSES[key][1]
            if key in ("pq", "classical") and row.get("group"):
                message = f"{message}, {row['group']}"
            badge = {
                "schemaVersion": 1,
                "label": "y2q",
                "message": message,
                "color": STATUSES[key][2],
                "cacheSeconds": 86400,
            }
            (folder / f"{row['domain']}.json").write_text(json.dumps(badge) + "\n", encoding="utf-8")


def index(runs):
    run = runs[-1]
    counts, answered = run.counts("global")
    tr_counts, tr_answered = run.counts("tr")
    exposed = counts["classical"] + counts["old"]
    body = (HERE / "index.html").read_text(encoding="utf-8")
    values = {
        "pq": counts["pq"],
        "answered": answered,
        "exposed": exposed,
        "pq_share": percent(counts["pq"], answered),
        "tr_pq": tr_counts["pq"],
        "tr_answered": tr_answered,
        "tr_pq_share": percent(tr_counts["pq"], tr_answered),
        "date": esc(run.date),
        "vantage": esc(run.vantage),
        "tool": esc(run.tool),
        "tranco": esc(run.tranco),
        "mosaic_global": mosaic(run, "global", "The 1,000 highest-ranked domains"),
        "legend_global": legend(run, "global"),
        "mosaic_tr": mosaic(run, "tr", "The 100 highest-ranked .tr domains"),
        "legend_tr": legend(run, "tr"),
        "table_global": table(run, "global"),
        "table_tr": table(run, "tr"),
        "trend": trend(runs),
        "site": SITE_URL,
        "repo": REPO_URL,
    }
    for key, value in values.items():
        body = body.replace("{{" + key + "}}", str(value))
    return page(
        "The post-quantum web",
        f"{counts['pq']} of the {answered} most visited domains that answer negotiate post-quantum key exchange. "
        "Measured every week with y2q.",
        body,
    )


def report(study):
    body = (HERE / "report-2026-12.html").read_text(encoding="utf-8")
    body = body.replace("{{mosaic_global}}", mosaic(study, "global", "The 1,000 highest-ranked domains"))
    body = body.replace("{{legend_global}}", legend(study, "global"))
    body = body.replace("{{mosaic_tr}}", mosaic(study, "tr", "The 100 highest-ranked .tr domains"))
    body = body.replace("{{legend_tr}}", legend(study, "tr"))
    body = body.replace("{{repo}}", REPO_URL)
    return page(
        "Most of the web is post-quantum now. Most of .gov.tr is not.",
        "What y2q found on the 1,000 most visited domains, the 100 most visited .tr domains "
        "and the 100 most starred repositories, December 2026.",
        body,
        depth=1,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", action="append", required=True, help="a run directory; repeat, oldest first")
    parser.add_argument("--study", default="study/data/2026-12-04", help="the run the December report describes")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    runs = sorted((Run(path) for path in args.run), key=lambda run: run.date)
    out = pathlib.Path(args.out)
    shutil.rmtree(out, ignore_errors=True)
    (out / "report").mkdir(parents=True)
    for asset in ("style.css", "site.js", "social-preview.png"):
        source = HERE / asset if (HERE / asset).exists() else HERE.parent / "docs" / "assets" / asset
        shutil.copy(source, out / asset)
    (out / "index.html").write_text(index(runs), encoding="utf-8")
    (out / "report" / "2026-12.html").write_text(report(Run(args.study)), encoding="utf-8")
    badges(runs[-1], out)
    latest = {"date": runs[-1].date, "vantage": runs[-1].vantage, "tool": runs[-1].tool, "runs": [r.date for r in runs]}
    (out / "latest.json").write_text(json.dumps(latest, indent=1) + "\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    print(f"wrote {out} from {len(runs)} run(s), latest {runs[-1].date}")


if __name__ == "__main__":
    main()
