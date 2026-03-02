import argparse
from pathlib import Path

from triage_engine.loader import load_events
from triage_engine.detector import detect_suspicious_events
from triage_engine.mapping import map_finding_to_attack
from triage_engine.timeline import build_timeline
from triage_engine.reporter import (
    write_json_summary,
    build_markdown_report,
    write_markdown_report,
)


def ensure_output_dir(output_dir: Path) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Sysmon-style JSON logs and generate a triage report."
    )
    parser.add_argument(
        "--input",
        required=True,
        help="Path to the input JSON log file",
    )
    parser.add_argument(
        "--output",
        default="results",
        help="Directory to store generated reports",
    )

    args = parser.parse_args()
    input_path = Path(args.input)
    output_dir = Path(args.output)

    ensure_output_dir(output_dir)

    events = load_events(input_path)
    findings = detect_suspicious_events(events)

    for finding in findings:
        finding["attack_mapping"] = map_finding_to_attack(finding["type"])

    timeline = build_timeline(findings)

    summary = {
        "source_file": input_path.name,
        "total_events": len(events),
        "suspicious_findings": len(timeline),
        "findings": timeline,
    }

    json_output_path = output_dir / "triage_summary.json"
    markdown_output_path = output_dir / "triage_report.md"

    write_json_summary(summary, json_output_path)

    markdown_report = build_markdown_report(input_path.name, len(events), timeline)
    write_markdown_report(markdown_report, markdown_output_path)

    print("\n[+] Triage completed successfully.\n")
    print(f"Total events processed: {len(events)}")
    print(f"Suspicious findings: {len(timeline)}\n")

    for finding in timeline:
        print(f"- {finding['timestamp']} | {finding['type']} | Severity: {finding['severity']}")

    print("\n[+] Reports generated:")
    print(f"  - JSON: {json_output_path}")
    print(f"  - Markdown: {markdown_output_path}")


if __name__ == "__main__":
    main()