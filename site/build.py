#!/usr/bin/env python3
"""Builds the post-quantum web leaderboard: a static site from study runs.

    python3 site/build.py --run study/data/2026-12-04 --run runs/2026-12-07 --out _site

Each run directory holds one sites-<list>.json per list in study/lists.toml,
as written by study/sites.py, and may hold meta.json with "date" and
"vantage". The newest run fills the tables, the country pages and the badges;
every run adds a point to the trends. Only the Python standard library is used.
"""

import argparse
import html
import json
import pathlib
import shutil
import tomllib

HERE = pathlib.Path(__file__).parent
LISTS = HERE.parent / "study" / "lists.toml"
SITE_URL = "https://beydemirfurkan.github.io/y2q/"
REPO_URL = "https://github.com/beydemirfurkan/y2q"

STATUSES = {
    # key: (label in the legend, badge message, badge colour)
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


def load_lists():
    with open(LISTS, "rb") as file:
        lists = tomllib.load(file)["list"]
    for entry in lists:
        entry.setdefault("suffix", "." + entry["id"])
    return lists


class Run:
    def __init__(self, path):
        self.path = pathlib.Path(path)
        meta_file = self.path / "meta.json"
        meta = json.loads(meta_file.read_text(encoding="utf-8")) if meta_file.exists() else {}
        self.date = meta.get("date", self.path.name)
        self.vantage = meta.get("vantage", "one network")
        self.lists = {
            file.stem.removeprefix("sites-"): json.loads(file.read_text(encoding="utf-8"))
            for file in sorted(self.path.glob("sites-*.json"))
        }
        self.tool = self.lists["global"].get("tool", "y2q")
        self.tranco = self.lists["global"].get("tranco_list", "")

    def has(self, name):
        return name in self.lists

    def sites(self, name):
        return self.lists[name]["sites"]

    def counts(self, name):
        counts = {key: 0 for key in STATUSES}
        for row in self.sites(name):
            counts[status(row)] += 1
        answered = len(self.sites(name)) - counts["none"]
        return counts, answered

    def share(self, name, key="pq"):
        counts, answered = self.counts(name)
        return counts[key] / answered if answered else 0


def esc(text):
    return html.escape(str(text), quote=True)


def percent(part, whole):
    return f"{round(100 * part / whole)}%" if whole else "–"


def fill(template, values):
    for key, value in values.items():
        template = template.replace("{{" + key + "}}", str(value))
    return template


def page(title, description, body, depth=0):
    template = (HERE / "page.html").read_text(encoding="utf-8")
    return fill(
        template,
        {"title": esc(title), "description": esc(description), "root": "../" * depth, "repo": REPO_URL, "body": body},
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
    counts, _ = run.counts(name)
    summary = (
        f"{label}: {counts['pq']} post-quantum, {counts['classical']} classical with TLS 1.3, "
        f"{counts['old']} without TLS 1.3, {counts['none']} no answer"
    )
    size = "large" if len(cells) > 200 else "small"
    return f'<div class="mosaic mosaic-{size}" role="img" aria-label="{esc(summary)}">{"".join(cells)}</div>'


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


def trend(runs, series):
    """A line per (list id, label, css class) over the runs that measured it."""
    lines_data = []
    for name, label, css in series:
        points = [(run.date, run.share(name)) for run in runs if run.has(name)]
        lines_data.append((points, label, css))
    dates = sorted({date for points, _, _ in lines_data for date, _ in points})
    if len(dates) < 2:
        return '<p class="note">The measurement repeats every Monday. The trend appears with the second run.</p>'
    width, height, pad, left = 640, 220, 32, 48

    def x(date):
        return left + dates.index(date) * (width - left - pad) / (len(dates) - 1)

    def y(share):
        return height - pad - share * (height - 2 * pad)

    marks = []
    for points, label, css in lines_data:
        if not points:
            continue
        path = " ".join(f"{x(d):.1f},{y(s):.1f}" for d, s in points)
        last_date, last = points[-1]
        marks.append(f'<polyline class="line {css}" points="{path}"/>')
        marks.append(
            f'<text class="end {css}" x="{x(last_date) - 4:.1f}" y="{y(last) - 8:.1f}" '
            f'text-anchor="end">{esc(label)}: {round(100 * last)}%</text>'
        )
    grid = "".join(
        f'<line class="grid" x1="{left}" x2="{width - pad}" y1="{y(s):.1f}" y2="{y(s):.1f}"/>'
        f'<text class="axis" x="{left - 6}" y="{y(s) + 4:.1f}" text-anchor="end">{round(s * 100)}%</text>'
        for s in (0, 0.25, 0.5, 0.75, 1)
    )
    axis = (
        f'<text class="axis" x="{left}" y="{height - 8}">{esc(dates[0])}</text>'
        f'<text class="axis" x="{width - pad}" y="{height - 8}" text-anchor="end">{esc(dates[-1])}</text>'
    )
    label = "Share of answering domains with post-quantum key exchange, per weekly run"
    return (
        f'<svg class="trend" viewBox="0 0 {width} {height}" role="img" aria-label="{label}">'
        f"{grid}{''.join(marks)}{axis}</svg>"
    )


def badges(run, out):
    folder = out / "badge"
    folder.mkdir(parents=True, exist_ok=True)
    seen = set()
    for name in run.lists:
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


def countries_table(run, countries, depth=0):
    """Every country of the run, most post-quantum first."""
    rows = []
    ranked = sorted((c for c in countries if run.has(c["id"])), key=lambda c: -run.share(c["id"]))
    for country in ranked:
        counts, answered = run.counts(country["id"])
        rows.append(
            f'<tr><td><a href="{"../" * depth}country/{country["id"]}.html">{esc(country["name"])}</a></td>'
            f'<td><code>{esc(country["suffix"])}</code></td>'
            f'<td class="num">{answered}</td>'
            f'<td class="num bar"><span style="--share:{run.share(country["id"]):.3f}"></span>'
            f'{percent(counts["pq"], answered)}</td>'
            f'<td class="num">{percent(counts["old"], answered)}</td></tr>'
        )
    return (
        '<table class="countries"><thead><tr><th>Country</th><th>Top-level domain</th><th class="num">Answered</th>'
        '<th class="num">Post-quantum key exchange</th><th class="num">No TLS 1.3</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>"
    )


def list_buttons(run, lists):
    buttons = []
    for entry in lists:
        if run.has(entry["id"]):
            pressed = "true" if entry["id"] == "global" else "false"
            buttons.append(f'<button type="button" data-list="{entry["id"]}" aria-pressed="{pressed}">{esc(entry["name"])}</button>')
    return "".join(buttons)


def table_wraps(run, lists):
    wraps = []
    for entry in lists:
        if run.has(entry["id"]):
            hidden = "" if entry["id"] == "global" else " hidden"
            wraps.append(f'<div class="table-wrap" data-list="{entry["id"]}"{hidden}>{table(run, entry["id"])}</div>')
    return "".join(wraps)


def index(runs, lists):
    run = runs[-1]
    countries = [entry for entry in lists if entry["id"] != "global"]
    counts, answered = run.counts("global")
    body = fill(
        (HERE / "index.html").read_text(encoding="utf-8"),
        {
            "pq": counts["pq"],
            "answered": answered,
            "exposed": counts["classical"] + counts["old"],
            "date": esc(run.date),
            "vantage": esc(run.vantage),
            "tool": esc(run.tool),
            "tranco": esc(run.tranco),
            "mosaic_global": mosaic(run, "global", "The 1,000 highest-ranked domains"),
            "legend_global": legend(run, "global"),
            "list_buttons": list_buttons(run, lists),
            "tables": table_wraps(run, lists),
            "countries": countries_table(run, countries),
            "trend": trend(runs, [("global", "Top 1,000", "pq")]),
            "repo": REPO_URL,
        },
    )
    return page(
        "The post-quantum web",
        f"{counts['pq']} of the {answered} most visited domains that answer negotiate post-quantum key exchange. "
        "Measured every week with y2q.",
        body,
    )


def country(runs, entry, lists):
    run = runs[-1]
    name, label = entry["id"], entry["name"]
    counts, answered = run.counts(name)
    global_counts, global_answered = run.counts("global")
    body = fill(
        (HERE / "country.html").read_text(encoding="utf-8"),
        {
            "name": esc(label),
            "suffix": esc(entry["suffix"]),
            "size": len(run.sites(name)),
            "pq": counts["pq"],
            "answered": answered,
            "share": percent(counts["pq"], answered),
            "global_share": percent(global_counts["pq"], global_answered),
            "old": counts["old"],
            "date": esc(run.date),
            "vantage": esc(run.vantage),
            "tool": esc(run.tool),
            "tranco": esc(run.tranco),
            "mosaic": mosaic(run, name, f"The {len(run.sites(name))} highest-ranked {entry['suffix']} domains"),
            "legend": legend(run, name),
            "table": f'<div class="table-wrap" data-list="{name}">{table(run, name)}</div>',
            "trend": trend(runs, [("global", "Top 1,000", "pq"), (name, label, "tr")]),
            "countries": countries_table(run, [e for e in lists if e["id"] != "global"], depth=1),
            "repo": REPO_URL,
        },
    )
    return page(
        f"The post-quantum web in {label}",
        f"{counts['pq']} of the {answered} highest-ranked {entry['suffix']} domains that answer negotiate "
        "post-quantum key exchange. Measured every week with y2q.",
        body,
        depth=1,
    )


def report(study):
    body = fill(
        (HERE / "report-2026-12.html").read_text(encoding="utf-8"),
        {
            "mosaic_global": mosaic(study, "global", "The 1,000 highest-ranked domains"),
            "legend_global": legend(study, "global"),
            "mosaic_tr": mosaic(study, "tr", "The 100 highest-ranked .tr domains"),
            "legend_tr": legend(study, "tr"),
            "repo": REPO_URL,
        },
    )
    return page(
        "Most of the web is post-quantum now. Most of .gov.tr is not.",
        "What y2q found on the 1,000 most visited domains, the 100 most visited .tr domains "
        "and the 100 most starred repositories, December 2026.",
        body,
        depth=1,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--run", action="append", required=True, help="a run directory; repeat for each")
    parser.add_argument("--study", default="study/data/2026-12-04", help="the run the December report describes")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    lists = load_lists()
    runs = sorted((Run(path) for path in args.run), key=lambda run: run.date)
    latest = runs[-1]
    out = pathlib.Path(args.out)
    shutil.rmtree(out, ignore_errors=True)
    (out / "report").mkdir(parents=True)
    (out / "country").mkdir()
    for asset in ("style.css", "site.js"):
        shutil.copy(HERE / asset, out / asset)
    shutil.copy(HERE.parent / "docs" / "assets" / "social-preview.png", out / "social-preview.png")
    (out / "index.html").write_text(index(runs, lists), encoding="utf-8")
    for entry in lists:
        if entry["id"] != "global" and latest.has(entry["id"]):
            (out / "country" / f"{entry['id']}.html").write_text(country(runs, entry, lists), encoding="utf-8")
    (out / "report" / "2026-12.html").write_text(report(Run(args.study)), encoding="utf-8")
    badges(latest, out)
    summary = {
        "date": latest.date,
        "vantage": latest.vantage,
        "tool": latest.tool,
        "runs": [run.date for run in runs],
        "lists": {name: {"answered": latest.counts(name)[1], "post_quantum": latest.counts(name)[0]["pq"]} for name in latest.lists},
    }
    (out / "latest.json").write_text(json.dumps(summary, indent=1) + "\n", encoding="utf-8")
    (out / ".nojekyll").write_text("", encoding="utf-8")
    print(f"wrote {out} from {len(runs)} run(s), latest {latest.date}, lists {', '.join(latest.lists)}")


if __name__ == "__main__":
    main()
