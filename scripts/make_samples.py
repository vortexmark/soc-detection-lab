"""Generates the synthetic telemetry in samples/. Pure data: no files are touched and nothing is encrypted.

  benign_workday.jsonl          a normal office day, including a backup job writing big .zip files (high entropy,
                                but compressed on purpose) and an IT admin restarting a service
  ransomware_simulation.jsonl   the telemetry a ransomware run leaves behind, in the order it usually happens
  sysmon_wazuh_sample.jsonl     a few of the same events in Wazuh's Sysmon alert format
"""
import json
import os
import random

rng = random.Random(42)
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "samples")
HOST = "LAB-WIN10"
T0 = 1_765_270_800  # 2025-12-09 09:00 UTC, fixed so tests are repeatable
USER = r"C:\Users\student"
DIRS = [USER + d for d in (r"\Documents", r"\Documents\Assignments", r"\Desktop", r"\Pictures", r"\Downloads", r"\Documents\HTF")]
EXTS = [".docx", ".xlsx", ".pdf", ".txt", ".jpg", ".pptx", ".csv"]


def ev(ts, type_, pid, image, **kw):
    return {"ts": round(ts, 3), "type": type_, "host": HOST, "pid": pid, "image": image, **kw}


def benign():
    out, t = [], T0
    word, excel = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", r"C:\Program Files\Microsoft Office\root\Office16\EXCEL.EXE"
    out.append(ev(t, "process", 4100, r"C:\Windows\explorer.exe", cmdline="explorer.exe"))
    for i in range(120):                                   # a day of saving documents, a few seconds to minutes apart
        t += rng.uniform(20, 240)
        img, ext = (word, ".docx") if rng.random() < 0.6 else (excel, ".xlsx")
        out.append(ev(t, "write", 5200 if img == word else 5300, img,
                      path=f"{rng.choice(DIRS)}\\report_{rng.randint(1, 30)}{ext}", entropy=round(rng.uniform(7.6, 7.95), 2)))
    t += 60                                               # nightly backup: 80 .zip writes in a minute, all high entropy
    for i in range(80):
        t += rng.uniform(0.2, 0.8)
        out.append(ev(t, "write", 6600, r"C:\Program Files\BackupAgent\agent.exe",
                      path=f"E:\\Backups\\2025-12-09\\part_{i:03}.zip", entropy=round(rng.uniform(7.9, 7.99), 2)))
    t += 30                                               # IT restarts the print spooler (not a backup service)
    out.append(ev(t, "process", 7000, r"C:\Windows\System32\net.exe", cmdline="net stop spooler"))
    out.append(ev(t + 2, "process", 7001, r"C:\Windows\System32\net.exe", cmdline="net start spooler"))
    for i in range(25):                                   # user renames holiday photos (same extension kept)
        t += rng.uniform(1, 3)
        out.append(ev(t, "rename", 4100, r"C:\Windows\explorer.exe",
                      path=f"{DIRS[3]}\\IMG_{1000 + i}.jpg", new_path=f"{DIRS[3]}\\naivasha_{i:02}.jpg", entropy=7.97))
    return out


def ransomware():
    out, t = [], T0 + 3600
    shell = r"C:\Windows\System32\cmd.exe"
    payload = USER + r"\AppData\Local\Temp\invoice_viewer.exe"
    out.append(ev(t, "process", 8100, payload, cmdline=f'"{payload}"'))
    t += 2
    for cmd, img in [("vssadmin.exe delete shadows /all /quiet", r"C:\Windows\System32\vssadmin.exe"),
                     ("bcdedit.exe /set {default} recoveryenabled no", r"C:\Windows\System32\bcdedit.exe"),
                     ("wbadmin delete catalog -quiet", r"C:\Windows\System32\wbadmin.exe"),
                     ("net stop VSS", r"C:\Windows\System32\net.exe")]:
        t += 0.4
        out.append(ev(t, "process", rng.randint(8200, 8300), img, cmdline=cmd, parent=shell))
    files = [f"{rng.choice(DIRS)}\\file_{i:03}{rng.choice(EXTS)}" for i in range(150)]
    for i, f in enumerate(files):
        t += rng.uniform(0.03, 0.12)
        out.append(ev(t, "write", 8100, payload, path=f, entropy=round(rng.uniform(7.97, 7.999), 3)))
        out.append(ev(t + 0.01, "rename", 8100, payload, path=f, new_path=f + ".locked", entropy=round(rng.uniform(7.97, 7.999), 3)))
        if i % 25 == 0:
            note_dir = f.rsplit("\\", 1)[0]
            out.append(ev(t + 0.02, "write", 8100, payload, path=note_dir + "\\HOW_TO_RECOVER_FILES.txt", entropy=4.4))
    for d in DIRS:   # the note is dropped in every folder at the end
        t += 0.05
        out.append(ev(t, "write", 8100, payload, path=d + "\\HOW_TO_RECOVER_FILES.txt", entropy=4.4))
    t += 1
    out.append(ev(t, "process", 8400, r"C:\Windows\System32\wevtutil.exe", cmdline="wevtutil.exe cl Security"))
    return sorted(out, key=lambda e: e["ts"])


def sysmon():
    def wz(eid, ts, **ed):
        return {"timestamp": ts, "agent": {"name": HOST},
                "data": {"win": {"system": {"eventID": str(eid), "computer": HOST}, "eventdata": ed}}}
    return [
        wz(1, "2025-12-09T10:00:02.400+00:00", processId="8210", image=r"C:\Windows\System32\vssadmin.exe",
           commandLine="vssadmin.exe delete shadows /all /quiet"),
        wz(1, "2025-12-09T10:00:02.800+00:00", processId="8211", image=r"C:\Windows\System32\bcdedit.exe",
           commandLine="bcdedit.exe /set {default} recoveryenabled no"),
        wz(11, "2025-12-09T10:00:05.100+00:00", processId="8100", image=USER + r"\AppData\Local\Temp\invoice_viewer.exe",
           targetFilename=USER + r"\Documents\HOW_TO_RECOVER_FILES.txt"),
        wz(11, "2025-12-09T10:00:06.000+00:00", processId="1200", image=r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE",
           targetFilename=USER + r"\Documents\notes.docx"),
    ]


os.makedirs(OUT, exist_ok=True)
for name, rows in [("benign_workday.jsonl", benign()), ("ransomware_simulation.jsonl", ransomware()),
                   ("sysmon_wazuh_sample.jsonl", sysmon())]:
    with open(os.path.join(OUT, name), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    print(f"{name}: {len(rows)} events")
