"""Render a SENTRA door lab evidence capture as a standalone HTML report."""

import argparse
import html
import json
from pathlib import Path


EVIDENCE_FILES = (
    ("mqtt-transcript.txt", "MQTT transcript"),
    ("sqlite-events.csv", "SQLite row export"),
    ("evaluation.json", "Evaluation JSON"),
    ("simulated-payloads.jsonl", "Simulator payloads"),
    ("door_lab.db", "SQLite database"),
)

STYLES = """
:root {
    color-scheme: dark;
    font: 15px/1.45 "Segoe UI", system-ui, sans-serif;
    background: #181818;
    color: #f3f3f3;
    --panel: #202020;
    --border: #363636;
    --muted: #c5c5c5;
    --blue: #65a6f7;
    --cyan: #77d5ed;
}
* { box-sizing: border-box; }
body { margin: 0; }
main { max-width: 1160px; margin: 28px auto; padding: 0 24px; }
header { margin-bottom: 20px; }
h1 { margin: 0; font-size: clamp(2.25rem, 5vw, 3.15rem); font-weight: 900; line-height: 1; }
p { margin: 6px 0 0; }
header p, .detail { color: var(--muted); }
.overview { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; }
section {
    min-width: 0;
    margin-bottom: 10px;
    padding: 13px 15px;
    border: 1px solid var(--border);
    border-radius: 6px;
    background: var(--panel);
}
h2 { margin: 0 0 8px; font-size: 1rem; font-weight: 650; }
.table-scroll { overflow-x: auto; }
table {
    width: 100%;
    border-collapse: collapse;
    font-size: .91rem;
    font-variant-numeric: tabular-nums;
}
th, td { padding: 7px 9px; text-align: right; }
th:first-child, td:first-child { text-align: left; }
thead th { background: #282828; color: var(--muted); border-bottom: 1px solid #555; }
tbody td { border-bottom: 1px solid #333; }
tbody tr:last-child td { border-bottom: 0; }
tbody tr:nth-child(even) { background: #242424; }
.replays tbody td:last-child { color: var(--blue); font-weight: 700; }
.detectors tbody tr:first-child td:first-child { color: var(--blue); font-weight: 650; }
.detectors tbody tr:last-child td:first-child { color: var(--cyan); font-weight: 650; }
.scenarios table { min-width: 525px; }
.scenarios th:nth-child(3), .scenarios td:nth-child(3) { color: var(--blue); }
.scenarios th:nth-child(4), .scenarios td:nth-child(4) { color: var(--cyan); }
.detail { margin-top: 10px; font-size: .875rem; }
nav { display: flex; flex-wrap: wrap; gap: 8px 22px; }
a { color: var(--blue); text-underline-offset: 3px; }
a:hover { color: var(--cyan); }
a:focus-visible, .table-scroll:focus-visible { outline: 2px solid var(--cyan); outline-offset: 3px; }
@media (max-width: 840px) {
    main { margin: 20px auto; padding: 0 12px; }
    .overview { grid-template-columns: 1fr; gap: 0; }
}
@media (max-width: 430px) {
    section { padding: 10px; }
    th, td { padding: 7px 5px; }
    .overview table { min-width: 295px; }
}
"""


def table(headers, rows, heading_id):
    headings = "".join(f'<th scope="col">{html.escape(heading)}</th>' for heading in headers)
    contents = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(cell))}</td>" for cell in row) + "</tr>"
        for row in rows
    )
    return (
        f'<div class="table-scroll" role="region" aria-labelledby="{heading_id}" tabindex="0">'
        f"<table><thead><tr>{headings}</tr></thead><tbody>{contents}</tbody></table></div>"
    )


def render(folder):
    verification = json.loads((folder / "verification.json").read_text(encoding="utf-8"))
    result = json.loads((folder / "evaluation.json").read_text(encoding="utf-8"))

    replays = [
        (row["replay"], row["delivered"], row["stored"], row["duplicates"], row["sqlite_rows"])
        for row in verification["replays"]
    ]
    metrics = [
        (name, report["true_positives"], report["true_negatives"],
         report["false_positives"], report["false_negatives"])
        for name, report in (("Rules", result["rules"]), ("Anomaly", result["anomaly"]))
    ]
    scenarios = [
        (row["scenario"].replace("-", " ").capitalize(),
         "Alert" if row["expected_alert"] else "Clear",
         "Alert" if row["rules"] else "Clear",
         "Alert" if row["anomaly"] else "Clear",
         f"{row['anomaly_score']:.3f}")
        for row in result["scenarios"]
    ]
    replay_table = table(("Replay", "Delivered", "New rows", "Duplicates", "Total rows"), replays, "mqtt")
    detector_table = table(
        ("Detector", "True +", "True −", "False +", "False −"), metrics, "detectors"
    )
    scenario_table = table(("Scenario", "Expected", "Rules", "Anomaly", "Score"), scenarios, "scenarios")
    links = "".join(
        f'<a href="{filename}">{name}</a>'
        for filename, name in EVIDENCE_FILES
        if (folder / filename).is_file()
    )
    threshold = html.escape(str(result["anomaly_threshold"]))

    page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SENTRA v1.1 door monitoring lab</title>
<style>{STYLES}</style>
</head>
<body>
<main>
<header>
<h1>SENTRA</h1>
<p>Simulated door monitoring lab with local MQTT ingestion and a comparison of rule-based alerts and anomaly detection.</p>
</header>
<div class="overview">
<section class="replays"><h2 id="mqtt">MQTT ingestion</h2>{replay_table}</section>
<section class="detectors"><h2 id="detectors">Detector comparison</h2>{detector_table}</section>
</div>
<section class="scenarios">
<h2 id="scenarios">Held-out scenarios</h2>{scenario_table}
<p class="detail">Both detectors scored completed sessions. The anomaly threshold was {threshold}. Hardware validation remains pending.</p>
</section>
<section><h2>Evidence files</h2><nav aria-label="Evidence files">{links}</nav></section>
</main>
</body>
</html>
"""
    output = folder / "index.html"
    output.write_text(page, encoding="utf-8")
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Directory containing verification.json and evaluation.json")
    args = parser.parse_args()
    try:
        print(render(args.capture))
    except (OSError, ValueError, KeyError) as error:
        parser.exit(1, f"Door lab evidence: {error}\n")


if __name__ == "__main__":
    main()
