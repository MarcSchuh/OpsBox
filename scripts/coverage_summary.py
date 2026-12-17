"""Render a Markdown coverage summary from a Cobertura XML report.

Used by the CI "Tests" job to publish per-module coverage in the GitHub
job summary of every pull request. This replaces the tokenless Codecov
upload, which has been rejected by Codecov ("Token required") since
tokenless uploads were discontinued — the coverage data never arrived.

Usage:
    python scripts/coverage_summary.py [coverage.xml]
"""

from __future__ import annotations

import sys
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

DEFAULT_REPORT = Path("coverage.xml")


def module_name(filename: str) -> str:
    """Group a source file into its opsbox module (filenames are relative to src/opsbox)."""
    parts = Path(filename).parts
    if len(parts) > 1:
        return parts[0]
    return "opsbox (root)"


def parse_coverage(report: Path) -> dict[str, tuple[int, int]]:
    """Return per-module ``(covered_lines, total_lines)`` counts."""
    root = ET.parse(report).getroot()

    per_module: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for class_element in root.iter("class"):
        filename = class_element.get("filename", "")
        lines = class_element.findall("lines/line")
        if not filename or not lines:
            continue
        counts = per_module[module_name(filename)]
        counts[0] += sum(1 for line in lines if int(line.get("hits", "0")) > 0)
        counts[1] += len(lines)

    return {name: (counts[0], counts[1]) for name, counts in per_module.items()}


def render_markdown(per_module: dict[str, tuple[int, int]]) -> str:
    """Render the per-module coverage table, worst modules first."""
    total_covered = sum(covered for covered, _ in per_module.values())
    total_lines = sum(total for _, total in per_module.values())

    lines = [
        "## Test Coverage",
        "",
        "| Module | Covered | Total | Coverage |",
        "| --- | ---: | ---: | ---: |",
    ]
    for name, (covered, total) in sorted(
        per_module.items(),
        key=lambda item: item[1][0] / item[1][1] if item[1][1] else 1.0,
    ):
        lines.append(f"| {name} | {covered} | {total} | {covered / total:.1%} |")

    overall = total_covered / total_lines if total_lines else 0.0
    lines.append(
        f"| **Total** | **{total_covered}** | **{total_lines}** | **{overall:.1%}** |",
    )
    lines.append("")
    lines.append(
        f"**Overall line coverage: {overall:.1%}** (floor enforced via `--cov-fail-under=80`).",
    )
    lines.append("")
    return "\n".join(lines)


def main() -> None:
    """Print the coverage summary as Markdown."""
    report = Path(sys.argv[1]) if len(sys.argv) > 1 else DEFAULT_REPORT
    if not report.exists():
        print(f"No coverage report found at {report}.")
        sys.exit(1)

    print(render_markdown(parse_coverage(report)))


if __name__ == "__main__":
    main()
