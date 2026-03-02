def map_finding_to_attack(finding_type: str) -> dict:
    """
    Map detection types to MITRE ATT&CK-style metadata.
    """

    mapping = {
        "Encoded PowerShell": {
            "technique": "Command and Scripting Interpreter: PowerShell",
            "technique_id": "T1059.001",
        },
        "Suspicious Parent-Child Process": {
            "technique": "User Execution",
            "technique_id": "T1204",
        },
        "Scheduled Task Creation": {
            "technique": "Scheduled Task/Job",
            "technique_id": "T1053",
        },
        "Service Creation": {
            "technique": "Create or Modify System Process",
            "technique_id": "T1543",
        },
        "Outbound Network Connection": {
            "technique": "Application Layer Protocol",
            "technique_id": "T1071",
        },
    }

    return mapping.get(
        finding_type,
        {"technique": "Unknown", "technique_id": "N/A"}
    )