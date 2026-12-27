"""Command line.

  python -m detector replay samples/ransomware_simulation.jsonl      # run saved telemetry / Sysmon JSON
  python -m detector replay alerts.json --format wazuh               # Wazuh alerts.json works too
  python -m detector watch C:\\SRBS\\sandbox                          # live, with canary files
  python -m detector rules                                           # list rules and ATT&CK coverage
"""
import argparse
import json
import sys

from .engine import DEFAULT_RULES, Engine
from .events import parse

COLORS = {"low": "\033[37m", "medium": "\033[33m", "high": "\033[91m", "critical": "\033[1;97;41m"}
RESET = "\033[0m"


def show(alert, as_json: bool):
    if as_json:
        print(alert.to_json(), flush=True)
        return
    c = COLORS.get(alert.severity, "") if sys.stdout.isatty() else ""
    r = RESET if c else ""
    print(f"{c}[{alert.severity.upper():8}]{r} {alert.source:9} {alert.name}  actor={alert.actor}  "
          f"attack={','.join(alert.attack)}")
    if alert.source == "incident":
        print(f"           risk={alert.details['risk_score']}  evidence={', '.join(alert.details['evidence'])}")
        for step in alert.details["recommended_response"]:
            print(f"           -> {step}")


def read_events(path):
    with (sys.stdin if path == "-" else open(path, encoding="utf-8")) as f:
        for line in f:
            line = line.strip()
            if line:
                ev = parse(json.loads(line))
                if ev:
                    yield ev


def main(argv=None):
    ap = argparse.ArgumentParser(prog="detector", description="Ransomware behaviour detector (Sigma + correlation)")
    ap.add_argument("--rules", default=DEFAULT_RULES, help="folder of Sigma rules")
    ap.add_argument("--json", action="store_true", help="print alerts as JSON lines (for a SIEM)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("replay", help="analyse a JSON-lines file of events ('-' for stdin)")
    r.add_argument("file")
    w = sub.add_parser("watch", help="watch a folder live")
    w.add_argument("folder")
    w.add_argument("--no-canaries", action="store_true")
    sub.add_parser("rules", help="list loaded rules")
    a = ap.parse_args(argv)

    engine = Engine(a.rules)
    if a.cmd == "rules":
        for rule in engine.rules:
            print(f"{rule.level:9} {','.join(rule.attack):10} {rule.title}")
        return 0
    if a.cmd == "replay":
        alerts = engine.run(read_events(a.file))
        for al in alerts:
            show(al, a.json)
        incidents = sum(1 for al in alerts if al.source == "incident")
        if not a.json:
            print(f"\n{len(alerts)} alerts, {incidents} incident(s)")
        return 2 if incidents else 0
    from .watch import watch
    watch(a.folder, engine, lambda al: show(al, a.json), canaries=not a.no_canaries)
    return 0


if __name__ == "__main__":
    sys.exit(main())
