def build_timeline(findings: list[dict]) -> list[dict]:
    """
    Sort findings by timestamp to create a simple timeline.
    """

    return sorted(findings, key=lambda item: item.get("timestamp", ""))