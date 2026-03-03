```markdown id="i1m00t"
# Design Notes

## Goal
Build a lightweight Python based triage tool that analyzes structured endpoint logs and highlights suspicious activity patterns for analysts.

## Design Choices

### JSON first
Version 1 accepts JSON input rather than raw EVTX in order to focus on triage logic instead of file parsing complexity.

### Rule based detections
The tool uses simple rule based logic for suspicious activity identification. This keeps the behavior transparent and easy to explain.

### Modular structure
Loading, detection, timeline generation, ATT&CK mapping, and reporting are separated into different modules to make the project easier to maintain and extend.

## Output Strategy
The tool generates:
- JSON for structured findings
- Markdown for analyst readable reporting

## Known Limitations
Version 1 uses a controlled sample dataset and focused detection scope. This is intentional to ensure a clean MVP before expanding coverage.