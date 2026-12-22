"""Read a Cowrie JSON log (one JSON object per line)."""
import json


def parse_lines(lines):
    """Return (events, rejected). rejected holds (line number, reason) pairs."""
    events = []
    rejected = []
    for number, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except (ValueError, RecursionError):
            rejected.append((number, "not valid JSON"))
            continue
        if not isinstance(event, dict) or not isinstance(event.get("eventid"), str):
            rejected.append((number, "no eventid"))
            continue
        events.append(event)
    return events, rejected


def parse_file(path):
    with open(path, encoding="utf-8", errors="replace") as log:
        return parse_lines(log)
