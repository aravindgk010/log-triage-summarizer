# Log Triage Summarizer

A Python based security automation tool that analyzes Sysmon style JSON logs, identifies suspicious activity patterns, and generates analyst friendly triage reports.

## What this project does

This tool accepts a structured JSON log file and:

- detects suspicious behavior patterns
- builds a simple event timeline
- maps findings to MITRE ATT&CK style techniques
- exports a structured JSON summary
- generates a markdown triage report

## Detection Coverage

Version 1 currently detects:

- encoded PowerShell execution
- suspicious parent child process chains
- scheduled task creation
- service creation
- outbound network connections

## Why this project matters

SOC analysts and incident responders often need to quickly review large amounts of endpoint telemetry to identify suspicious activity. Manually reviewing raw logs is slow and error prone.

This project provides an automated first pass triage workflow that highlights notable events and converts them into readable investigation artifacts.

## Project Structure
```text
log-triage-summarizer/
├── .gitignore
├── README.md
├── main.py
├── requirements.txt
├── docs/
├── examples/
├── results/
├── samples/
└── triage_engine/
    ├── __init__.py
    ├── loader.py
    ├── detector.py
    ├── timeline.py
    ├── reporter.py
    └── mapping.py
````

## How to run

## 1. Create and activate a virtual environment

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

## 2. Run the tool

```powershell
python main.py --input samples/sample_sysmon.json --output results
```

## Output Files

The tool generates:

* triage_summary.json
* triage_report.md

## Example Use Cases

* quick triage of suspicious endpoint activity
* review of Sysmon process creation events
* initial investigation of phishing driven execution chains
* detection of persistence related behavior
* generation of analyst ready report artifacts

## Example Artifacts

See the examples/ folder for sample outputs:

* sample_triage_summary.json
* sample_triage_report.md

Limitations

* version 1 supports JSON input only
* sample dataset is intentionally small and controlled
* detections are rule based and limited to a focused MVP scope
* raw EVTX parsing is not included in this version

## Future Improvements

* support additional event types and broader detection coverage
* add repeated logon and brute force style detections
* improve network event analysis and destination enrichment
* support EVTX converted datasets or CSV input
* add confidence scoring and event tagging

## Author

Built as part of a cybersecurity project portfolio focused on security automation, incident response, and threat hunting workflows.