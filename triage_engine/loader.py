import json
from pathlib import Path


def load_events(file_path: Path) -> list[dict]:
    """
    Load events from a JSON file.
    """

    if not file_path.exists():
        raise FileNotFoundError(f"Input file not found: {file_path}")

    with file_path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError("Expected JSON input to be a list of event objects.")

    return data