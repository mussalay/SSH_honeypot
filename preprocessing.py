"""Cowrie JSONL -> one row per session; labels are evaluation metadata only."""
import ipaddress
import json
import re
from pathlib import Path

import pandas as pd

NUMERIC = ["duration", "attempts", "failed_logins", "command_count", "unique_commands", "mean_command_length", "success"]


def normalize(text):
    text = re.sub(r"https?://[^\s'\";]+|stratum\+tcp://\S+", " URL ", str(text))
    text = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\[[0-9a-fA-F:]+\]", " IP ", text)
    text = re.sub(r"\b[0-9a-fA-F]{32,128}\b", " HASH ", text)
    text = re.sub(r"ssh-(?:rsa|ed25519)\s+\S+|(?:api[_-]?key|token|password)=\S+", " KEY ", text, flags=re.I)
    return " ".join(text.lower().split())


def parse_logs(path):
    events, seen, invalid = [], set(), 0
    with Path(path).open(encoding="utf-8") as handle:
        for line in handle:
            if not line.strip():
                continue
            try:
                event = json.loads(line)
                if not isinstance(event, dict) or not event.get("session") or not event.get("eventid"):
                    raise ValueError("Missing event identity")
                timestamp = pd.to_datetime(event.get("timestamp"), utc=True, errors="coerce")
                if pd.isna(timestamp):
                    raise ValueError("Invalid timestamp")
                key = json.dumps(event, sort_keys=True)
                if key not in seen:
                    seen.add(key)
                    event["_time"] = timestamp
                    events.append(event)
            except (ValueError, TypeError):
                invalid += 1
    sessions = {}
    for event in sorted(events, key=lambda e: e["_time"]):
        sessions.setdefault(str(event["session"]), []).append(event)
    rows = []
    for sid, group in sessions.items():
        connect = next((e for e in group if e["eventid"] == "cowrie.session.connect"), group[0])
        commands = [str(e.get("input", "")) for e in group if e["eventid"] == "cowrie.command.input"]
        logins = [e for e in group if e["eventid"] in ("cowrie.login.success", "cowrie.login.failed")]
        try:
            ip = str(ipaddress.ip_address(str(connect.get("src_ip", ""))))
        except ValueError:
            ip = "unknown"
        rows.append({"session_id": sid, "started_at": group[0]["_time"].isoformat(), "src_ip": ip,
                     "behavior": connect.get("behavior", "Unknown"), "site": connect.get("site", "Unknown"),
                     "lat": connect.get("lat"), "lon": connect.get("lon"),
                     "duration": max(0., (group[-1]["_time"] - group[0]["_time"]).total_seconds()),
                     "attempts": len(logins), "failed_logins": sum(e["eventid"] == "cowrie.login.failed" for e in logins),
                     "success": int(any(e["eventid"] == "cowrie.login.success" for e in logins)),
                     "username": str(logins[-1].get("username", "unknown")) if logins else "unknown",
                     "password": str(logins[-1].get("password", "unknown")) if logins else "unknown",
                     "command_count": len(commands), "unique_commands": len(set(commands)),
                     "mean_command_length": sum(map(len, commands)) / max(len(commands), 1),
                     "commands": json.dumps(commands, ensure_ascii=False),
                     "text": normalize(" ; ".join(commands)) or "no commands",
                     "synthetic": bool(connect.get("synthetic", False))})
    frame = pd.DataFrame(rows)
    if frame.empty:
        raise ValueError("No valid sessions in input")
    frame.attrs["invalid_events"] = invalid
    frame.attrs["unique_events"] = len(events)
    return frame
