"""Live mode: watch a folder (for example the SRBS sandbox folder), plant canary files, and run every
file change through the same engine. Works on Windows, Linux and macOS.

The OS file-watch API does not say which process made a change, so every change in the watched folder
is attributed to one actor, "watch:<folder>". That is fine for a sandbox folder that only the simulator
touches; on a real host, use Sysmon (which does record the process) and the replay mode instead.
"""
from __future__ import annotations

import os
import secrets
import socket
import time

from .behaviour import CANARY_PREFIX, shannon_entropy
from .events import FILE_DELETE, FILE_RENAME, FILE_WRITE, Event

SAMPLE_BYTES = 64 * 1024

CANARY_TEXT = (
    "Quarterly budget - draft\n\nThis file is a decoy used for ransomware detection.\n"
    "Please do not open, move or edit it.\n"
)


def plant_canaries(folder: str, count: int = 3) -> list[str]:
    """Creates decoy files whose names sort first and last in the folder, where bulk encryptors start."""
    names = [f"{CANARY_PREFIX}000_budget.docx.txt", f"{CANARY_PREFIX}zzz_payroll.xlsx.txt", f"{CANARY_PREFIX}photos_backup.txt"]
    paths = []
    for name in names[:count]:
        p = os.path.join(folder, name)
        if not os.path.exists(p):
            with open(p, "w", encoding="utf-8") as f:
                f.write(CANARY_TEXT + secrets.token_hex(8) + "\n")
        paths.append(p)
    return paths


def file_entropy(path: str):
    try:
        with open(path, "rb") as f:
            return round(shannon_entropy(f.read(SAMPLE_BYTES)), 3)
    except OSError:
        return None


def watch(folder: str, engine, on_alert, canaries: bool = True, recursive: bool = True):
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer

    folder = os.path.abspath(folder)
    host = socket.gethostname()
    actor_image = f"watch:{folder}"
    if canaries:
        for p in plant_canaries(folder):
            print(f"[canary] {p}")

    class Handler(FileSystemEventHandler):
        def _emit(self, kind, path, new_path=""):
            target = new_path or path
            ent = file_entropy(target) if kind != FILE_DELETE else None
            ev = Event(ts=time.time(), kind=kind, host=host, image=actor_image, path=path, new_path=new_path, entropy=ent)
            for alert in engine.process(ev):
                on_alert(alert)

        def on_created(self, e):
            if not e.is_directory:
                self._emit(FILE_WRITE, e.src_path)

        def on_modified(self, e):
            if not e.is_directory:
                self._emit(FILE_WRITE, e.src_path)

        def on_moved(self, e):
            if not e.is_directory:
                self._emit(FILE_RENAME, e.src_path, e.dest_path)

        def on_deleted(self, e):
            if not e.is_directory:
                self._emit(FILE_DELETE, e.src_path)

    obs = Observer()
    obs.schedule(Handler(), folder, recursive=recursive)
    obs.start()
    print(f"[watch] {folder}  (Ctrl+C to stop)")
    try:
        while obs.is_alive():
            obs.join(1)
    except KeyboardInterrupt:
        pass
    finally:
        obs.stop()
        obs.join()
