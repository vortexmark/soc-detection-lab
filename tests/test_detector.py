import json
import os
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from detector import sigma_lite  # noqa: E402
from detector.behaviour import BehaviourDetector, Thresholds, shannon_entropy  # noqa: E402
from detector.engine import Engine  # noqa: E402
from detector.events import FILE_RENAME, FILE_WRITE, PROCESS, Event, parse  # noqa: E402

SAMPLES = os.path.join(ROOT, "samples")


def load(name):
    with open(os.path.join(SAMPLES, name), encoding="utf-8") as f:
        return [parse(json.loads(line)) for line in f if line.strip()]


# ---------------------------------------------------------------- end to end on the samples
def test_ransomware_simulation_raises_an_incident():
    alerts = Engine().run(load("ransomware_simulation.jsonl"))
    names = {a.name for a in alerts}
    assert "RANSOMWARE_SUSPECTED" in names
    assert {"Volume Shadow Copy Deletion", "bulk_extension_change", "high_entropy_writes", "ransom_note_spread"} <= names


def test_incident_fires_within_seconds_of_first_encryption():
    events = load("ransomware_simulation.jsonl")
    first_write = next(e.ts for e in events if e.kind == FILE_WRITE)
    payload_incident = next(a for a in Engine().run(events) if a.name == "RANSOMWARE_SUSPECTED" and a.actor.endswith(":8100"))
    assert payload_incident.ts - first_write < 5      # a few seconds, before most files are touched


def test_benign_workday_has_no_incident():
    alerts = Engine().run(load("benign_workday.jsonl"))
    assert not [a for a in alerts if a.source == "incident"]
    assert not [a for a in alerts if a.severity in ("high", "critical")]


def test_sysmon_format_from_wazuh_is_understood():
    events = load("sysmon_wazuh_sample.jsonl")
    assert [e.kind for e in events] == [PROCESS, PROCESS, FILE_WRITE, FILE_WRITE]
    names = {a.name for a in Engine().run(events)}
    assert {"Volume Shadow Copy Deletion", "Windows Recovery Disabled With Bcdedit", "RANSOMWARE_SUSPECTED"} <= names


# ---------------------------------------------------------------- Sigma rules
RULES = sigma_lite.load_rules(os.path.join(ROOT, "rules", "sigma"))


def fires(cmd, image):
    fields = {"Image": image, "CommandLine": cmd, "TargetFilename": ""}
    return {r.title for r in RULES if sigma_lite.matches(r, "process_creation", fields)}


@pytest.mark.parametrize("image,cmd,rule", [
    (r"C:\Windows\System32\vssadmin.exe", "vssadmin delete shadows /all /quiet", "Volume Shadow Copy Deletion"),
    (r"C:\Windows\System32\VSSADMIN.EXE", "VSSADMIN Delete Shadows /All", "Volume Shadow Copy Deletion"),
    (r"C:\Windows\System32\wbem\WMIC.exe", "wmic shadowcopy delete", "Volume Shadow Copy Deletion"),
    (r"C:\Windows\System32\bcdedit.exe", "bcdedit /set {default} recoveryenabled no", "Windows Recovery Disabled With Bcdedit"),
    (r"C:\Windows\System32\net.exe", "net stop VSS", "Backup Or Shadow Copy Service Stopped"),
    (r"C:\Windows\System32\wevtutil.exe", "wevtutil cl Security", "Windows Event Logs Cleared From Command Line"),
])
def test_rule_fires(image, cmd, rule):
    assert rule in fires(cmd, image)


@pytest.mark.parametrize("image,cmd", [
    (r"C:\Windows\System32\vssadmin.exe", "vssadmin list shadows"),
    (r"C:\Windows\System32\bcdedit.exe", "bcdedit /enum"),
    (r"C:\Windows\System32\net.exe", "net stop spooler"),
    (r"C:\Windows\System32\wevtutil.exe", "wevtutil qe Security /c:5"),
])
def test_rule_stays_quiet_on_admin_work(image, cmd):
    assert fires(cmd, image) == set()


def test_every_rule_has_attack_mapping_and_valid_sigma():
    from sigma.collection import SigmaCollection
    coll = SigmaCollection.load_ruleset([os.path.join(ROOT, "rules", "sigma")])
    assert len(coll.rules) == len(RULES) >= 7
    assert all(r.attack for r in RULES)


# ---------------------------------------------------------------- behaviour units
def test_entropy_values():
    assert shannon_entropy(b"aaaa") == 0
    assert shannon_entropy(os.urandom(65536)) > 7.9
    assert 3 < shannon_entropy(b"The quick brown fox jumps over the lazy dog" * 50) < 5


def test_compressed_files_do_not_count_as_encryption():
    det = BehaviourDetector(Thresholds(high_entropy_writes=5))
    out = []
    for i in range(20):
        out += det.process(Event(ts=i * 0.1, kind=FILE_WRITE, pid=1, path=f"/data/archive_{i}.zip", entropy=7.99))
    assert not [f for f in out if f.name == "high_entropy_writes"]


def test_canary_rename_on_linux_paths():
    det = BehaviourDetector()
    out = det.process(Event(ts=1, kind=FILE_RENAME, pid=9, path="/srv/share/~canary_000_budget.docx.txt",
                            new_path="/srv/share/~canary_000_budget.docx.txt.locked"))
    assert [f.name for f in out] == ["canary_file_touched"]


def test_live_watcher_catches_canary(tmp_path):
    pytest.importorskip("watchdog")
    from detector.watch import plant_canaries
    paths = plant_canaries(str(tmp_path))
    assert len(paths) == 3 and all(os.path.exists(p) for p in paths)
    engine = Engine()
    ev = Event(ts=time.time(), kind=FILE_WRITE, image=f"watch:{tmp_path}", path=paths[0], entropy=7.99)
    assert any(a.name == "canary_file_touched" for a in engine.process(ev))
