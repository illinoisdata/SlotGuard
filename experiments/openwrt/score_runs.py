"""Summarize the recorded blind grades against each run's assignment key."""

import csv
from collections import defaultdict
from pathlib import Path


def read_rows(path, delimiter):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file, delimiter=delimiter))


def summarize(run, score_file, delimiter):
    assignments = {
        row["response"]: row["method"]
        for row in read_rows(run / "key.tsv", "\t")
    }
    totals = defaultdict(list)
    for row in read_rows(run / score_file, delimiter):
        method = assignments.pop(row["id"])
        points = [int(row[case]) for case in ("ddns", "telemetry", "enrollment", "routing")]
        if any(point not in (0, 1) for point in points):
            raise ValueError(f"Invalid score for {row['id']}")
        totals[method].append(sum(points))
    if assignments or set(totals) != {"metadata", "slotguard"}:
        raise ValueError(f"Incomplete assignments for {run.name}")
    for method, scores in sorted(totals.items()):
        if len(scores) != 3:
            raise ValueError(f"Expected three responses for {method}")
        print(f"{run.name}\t{method}\t{sum(scores)}/12\t{scores}")


root = Path(__file__).resolve().parent / "agents"
summarize(root / "original-prompt", "scores.csv", ",")
summarize(root / "explicit-structure", "scores.tsv", "\t")
