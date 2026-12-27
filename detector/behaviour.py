"""Behaviour correlation: the part single-event rules cannot do.

Ransomware is loud in aggregate. One file write is normal; one process rewriting 200 files with
high-entropy content and a new extension in 20 seconds is not. These detectors keep a short sliding window
of file activity per actor (process) and raise an alert when a pattern crosses its threshold.
"""
from __future__ import annotations

import math
import ntpath
import os
import posixpath
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field

from .events import FILE_KINDS, FILE_RENAME, FILE_WRITE, Event

# Content that is already compressed or encrypted by design is high-entropy for innocent reasons.
COMPRESSED_EXT = {".zip", ".7z", ".rar", ".gz", ".bz2", ".xz", ".zst", ".jpg", ".jpeg", ".png", ".gif", ".webp",
                  ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".pdf", ".docx", ".xlsx", ".pptx", ".jar", ".apk",
                  ".whl", ".pyc", ".cab", ".msi", ".iso"}
NOTE_HINTS = ("decrypt", "recover", "restore", "ransom", "_readme", "how_to", "your_files", "!read")
CANARY_PREFIX = "~canary_"


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, 0 (constant) to 8 (random). Encrypted data sits very close to 8."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def _split(path: str):
    mod = ntpath if ("\\" in path or (len(path) > 1 and path[1] == ":")) else posixpath
    return mod.dirname(path), mod.basename(path)


def _ext(path: str) -> str:
    return os.path.splitext(_split(path)[1])[1].lower()


@dataclass
class Thresholds:
    window: float = 30.0          # seconds of history kept per actor
    mass_changes: int = 40        # file writes/renames/deletes by one actor inside the window
    ext_changes: int = 15         # renames to the same new extension inside the window
    high_entropy: float = 7.5     # bits/byte that counts as "looks encrypted"
    high_entropy_writes: int = 10
    note_dirs: int = 3            # same note-like file name dropped into this many folders
    note_window: float = 120.0


@dataclass
class Finding:
    ts: float
    name: str
    severity: str
    actor: str
    attack: list
    details: dict = field(default_factory=dict)


class BehaviourDetector:
    def __init__(self, t: Thresholds | None = None):
        self.t = t or Thresholds()
        self.file_events = defaultdict(deque)            # actor -> deque[Event]
        self.notes = defaultdict(lambda: defaultdict(float))   # note name -> {dir: last ts}
        self.fired = {}                                  # (actor, name) -> ts, to avoid repeating an alert

    def _fire(self, ev: Event, name, severity, attack, **details):
        key = (ev.actor, name)
        if key in self.fired and ev.ts - self.fired[key] < self.t.window:
            return []
        self.fired[key] = ev.ts
        return [Finding(ev.ts, name, severity, ev.actor, attack, {"image": ev.image, **details})]

    def process(self, ev: Event):
        if ev.kind not in FILE_KINDS:
            return []
        out = []
        target = ev.new_path or ev.path
        folder, base = _split(target)

        # 1. Canary / decoy files: nothing legitimate touches them.
        if any(_split(p)[1].lower().startswith(CANARY_PREFIX) for p in (ev.path, ev.new_path) if p):
            out += self._fire(ev, "canary_file_touched", "critical", ["T1486"], file=target, action=ev.kind)

        # 2. Sliding window of this actor's file activity.
        q = self.file_events[ev.actor]
        q.append(ev)
        while q and q[0].ts < ev.ts - self.t.window:
            q.popleft()

        if len(q) >= self.t.mass_changes:
            folders = {_split(e.new_path or e.path)[0] for e in q}
            out += self._fire(ev, "mass_file_modification", "medium", ["T1486", "T1485"],
                              events=len(q), folders=len(folders), seconds=self.t.window)

        renames = [e for e in q if e.kind == FILE_RENAME and _ext(e.new_path) and _ext(e.new_path) != _ext(e.path)]
        if renames:
            ext, n = Counter(_ext(e.new_path) for e in renames).most_common(1)[0]
            if n >= self.t.ext_changes:
                out += self._fire(ev, "bulk_extension_change", "high", ["T1486"], new_extension=ext, files=n)

        hot = [e for e in q if e.kind in (FILE_WRITE, FILE_RENAME) and e.entropy is not None
               and e.entropy >= self.t.high_entropy and _ext(e.new_path or e.path) not in COMPRESSED_EXT]
        if len(hot) >= self.t.high_entropy_writes:
            out += self._fire(ev, "high_entropy_writes", "high", ["T1486"], files=len(hot),
                              mean_entropy=round(sum(e.entropy for e in hot) / len(hot), 2))

        # 3. Ransom notes: the same note name appearing in many folders, from any actor.
        if ev.kind == FILE_WRITE and any(h in base.lower() for h in NOTE_HINTS) and _ext(base) in (".txt", ".html", ".hta", ".url"):
            seen = self.notes[base.lower()]
            seen[folder] = ev.ts
            recent = [d for d, ts in seen.items() if ts >= ev.ts - self.t.note_window]
            if len(recent) >= self.t.note_dirs:
                out += self._fire(ev, "ransom_note_spread", "critical", ["T1486"], note=base, folders=len(recent))
        return out
