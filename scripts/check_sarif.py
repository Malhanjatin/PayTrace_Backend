"""Fails if CodeQL found a high or critical security problem.

    python -m scripts.check_sarif <folder with .sarif files>

CodeQL itself only writes a report and would let the build pass. A finding without a score counts as
high, so nothing is missed.
"""

import json
import sys
from pathlib import Path
from typing import Any

# From this score on, GitHub calls a problem "high". The highest is 10.
HIGH = 7.0


def read_scores(run: dict[str, Any]) -> dict[str, float]:
    """Reads how serious each rule of a report is.

    Args:
        run: One run from a report.

    Returns:
        The score of each rule id. Rules without a score are left out.
    """
    tool = run["tool"]
    return {
        rule["id"]: float(rule["properties"]["security-severity"])
        for part in (tool["driver"], *tool.get("extensions", []))
        for rule in part.get("rules", [])
        if "security-severity" in rule.get("properties", {})
    }


def count_high(run: dict[str, Any]) -> int:
    """Prints every finding of a report.

    Args:
        run: One run from a report.

    Returns:
        How many findings are high or critical.
    """
    scores = read_scores(run)
    total = 0
    for result in run.get("results", []):
        rule = result.get("ruleId") or result.get("rule", {}).get("id", "unknown")
        is_high = scores.get(rule, HIGH) >= HIGH
        total += is_high
        place = (result.get("locations") or [{}])[0].get("physicalLocation", {})
        file = place.get("artifactLocation", {}).get("uri")
        line = place.get("region", {}).get("startLine")
        message = result.get("message", {}).get("text")
        print(f"{'HIGH' if is_high else 'note'} {rule} {file}:{line} {message}")
    return total


def main() -> None:
    """Checks every report in the folder.

    Raises:
        SystemExit: There is no report, or it holds a high-risk problem.
    """
    files = sorted(Path(sys.argv[1]).glob("*.sarif")) if len(sys.argv) == 2 else []
    if not files:
        raise SystemExit("Stopped: there is no CodeQL report, so the code was not checked.")
    high = sum(count_high(run) for file in files for run in json.loads(file.read_text())["runs"])
    if high:
        raise SystemExit(f"Stopped: CodeQL found {high} high-risk problem(s).")
    print("Code scan passed.")


if __name__ == "__main__":
    main()
