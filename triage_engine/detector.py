def detect_suspicious_events(events: list[dict]) -> list[dict]:
    """
    Detect suspicious patterns from Sysmon-style events.
    """

    findings = []

    suspicious_parent_child = [
        ("winword.exe", "powershell.exe"),
        ("excel.exe", "cmd.exe"),
        ("excel.exe", "powershell.exe"),
    ]

    for event in events:
        event_id = event.get("EventID")
        image = event.get("Image", "").lower()
        parent_image = event.get("ParentImage", "").lower()
        command_line = event.get("CommandLine", "").lower()
        timestamp = event.get("UtcTime", "Unknown")

        # Encoded PowerShell
        if "powershell.exe" in image and (" -enc " in command_line or "frombase64string" in command_line):
            findings.append({
                "timestamp": timestamp,
                "type": "Encoded PowerShell",
                "severity": "High",
                "details": event,
            })

        # Suspicious parent-child process chains
        for parent_proc, child_proc in suspicious_parent_child:
            if parent_proc in parent_image and child_proc in image:
                findings.append({
                    "timestamp": timestamp,
                    "type": "Suspicious Parent-Child Process",
                    "severity": "High",
                    "details": event,
                })

        # Scheduled task creation
        if event_id == 1 and "schtasks" in command_line and "/create" in command_line:
            findings.append({
                "timestamp": timestamp,
                "type": "Scheduled Task Creation",
                "severity": "Medium",
                "details": event,
            })

        # Service creation
        if event_id == 1 and "sc.exe" in image and " create " in f" {command_line} ":
            findings.append({
                "timestamp": timestamp,
                "type": "Service Creation",
                "severity": "Medium",
                "details": event,
            })

        # Suspicious outbound connection
        if event_id == 3 and event.get("DestinationIp"):
            findings.append({
                "timestamp": timestamp,
                "type": "Outbound Network Connection",
                "severity": "Medium",
                "details": event,
            })

    return findings