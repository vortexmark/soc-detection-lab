"""A single, small event schema that every input (Sysmon via Wazuh/Winlogbeat, SRBS telemetry, the live
folder watcher) is normalised into, so the detection logic is written once.

Field names follow Sigma's Windows taxonomy (Image, CommandLine, TargetFilename) so Sigma rules can be
evaluated directly against these events.
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field
from typing import Optional

# Event kinds
PROCESS = "process_creation"
FILE_WRITE = "file_write"
FILE_RENAME = "file_rename"
FILE_DELETE = "file_delete"
FILE_KINDS = (FILE_WRITE, FILE_RENAME, FILE_DELETE)

# Sysmon event IDs we understand
_SYSMON = {1: PROCESS, 11: FILE_WRITE, 2: FILE_WRITE, 23: FILE_DELETE, 26: FILE_DELETE}


@dataclass
class Event:
    ts: float                                # unix seconds
    kind: str
    host: str = "unknown"
    pid: Optional[int] = None
    image: str = ""                          # full path of the process that acted
    cmdline: str = ""
    path: str = ""                           # file affected (or old name, for a rename)
    new_path: str = ""                       # new name, for a rename
    entropy: Optional[float] = None          # bits per byte of the written content, if known (0-8)
    raw: dict = field(default_factory=dict, repr=False)

    @property
    def actor(self) -> str:
        """Who did it: host + pid when known, else the image, else 'unknown'."""
        if self.pid is not None:
            return f"{self.host}:{self.pid}"
        return f"{self.host}:{self.image or 'unknown'}"

    def sigma_fields(self) -> dict:
        """The event as Sigma field names, for the rule engine."""
        return {
            "Image": self.image,
            "CommandLine": self.cmdline,
            "TargetFilename": self.new_path or self.path,
            "SourceFilename": self.path if self.new_path else "",
            "ProcessId": self.pid,
        }

    @property
    def sigma_category(self) -> str:
        return "process_creation" if self.kind == PROCESS else "file_event"


def _ts(value) -> float:
    if value is None:
        return 0.0
    if isinstance(value, (int, float)):
        return float(value)
    s = str(value).strip().replace("Z", "+00:00")
    try:
        return dt.datetime.fromisoformat(s).timestamp()
    except ValueError:
        return dt.datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").timestamp()


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def from_sysmon(rec: dict) -> Optional[Event]:
    """Sysmon as shipped by Wazuh (data.win.system / data.win.eventdata) or Winlogbeat (winlog.*)."""
    win = rec.get("data", {}).get("win") or {}
    system = win.get("system") or rec.get("winlog", {}) or {}
    ed = win.get("eventdata") or rec.get("winlog", {}).get("event_data") or {}
    eid = _int(system.get("eventID") or system.get("event_id"))
    kind = _SYSMON.get(eid)
    if not kind:
        return None
    get = lambda *keys: next((ed[k] for k in keys if ed.get(k)), "")  # noqa: E731  (Wazuh lower-cases the first letter)
    return Event(
        ts=_ts(rec.get("timestamp") or rec.get("@timestamp") or system.get("systemTime")),
        kind=kind,
        host=system.get("computer") or rec.get("agent", {}).get("name") or "unknown",
        pid=_int(get("processId", "ProcessId")),
        image=get("image", "Image"),
        cmdline=get("commandLine", "CommandLine"),
        path=get("targetFilename", "TargetFilename"),
        raw=rec,
    )


def from_telemetry(rec: dict) -> Optional[Event]:
    """Flat JSON lines: {"ts","type","host","pid","image","cmdline","path","new_path","entropy"}.
    This is the format the SRBS Telemetry Logger can write, and the format of the files in samples/."""
    kind = {"process": PROCESS, "process_creation": PROCESS, "write": FILE_WRITE, "file_write": FILE_WRITE,
            "create": FILE_WRITE, "rename": FILE_RENAME, "file_rename": FILE_RENAME,
            "delete": FILE_DELETE, "file_delete": FILE_DELETE}.get(str(rec.get("type", "")).lower())
    if not kind:
        return None
    ent = rec.get("entropy")
    return Event(ts=_ts(rec.get("ts")), kind=kind, host=rec.get("host", "unknown"), pid=_int(rec.get("pid")),
                 image=rec.get("image", ""), cmdline=rec.get("cmdline", ""), path=rec.get("path", ""),
                 new_path=rec.get("new_path", ""), entropy=float(ent) if ent is not None else None, raw=rec)


def parse(rec: dict) -> Optional[Event]:
    """Auto-detects the input format."""
    if "data" in rec and "win" in rec.get("data", {}) or "winlog" in rec:
        return from_sysmon(rec)
    return from_telemetry(rec)
