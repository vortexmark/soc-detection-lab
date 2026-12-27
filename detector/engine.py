"""Ties the Sigma rules and the behaviour correlation together and decides when it is an incident.

Each alert adds risk to the actor that caused it. When one actor's risk passes the incident threshold
inside the risk window, the engine raises a single RANSOMWARE_SUSPECTED incident with everything that
led to it and the recommended response, which is what an analyst wants to see first.
"""
from __future__ import annotations

import json
import os
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from typing import Iterable, Optional

from . import sigma_lite
from .behaviour import BehaviourDetector, Thresholds
from .events import Event

RISK = {"low": 5, "medium": 20, "high": 40, "critical": 100}
INCIDENT_THRESHOLD = 100
RISK_WINDOW = 300.0
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_RULES = os.path.join(os.path.dirname(HERE), "rules", "sigma")

RESPONSE = [
    "Isolate the host from the network (Wazuh active response, EDR isolation, or unplug it).",
    "Suspend - do not kill - the process, so memory can still be captured for keys and forensics.",
    "Preserve evidence: memory image, $MFT, event logs, the dropped note and one encrypted sample.",
    "Check other hosts for the same process hash, note name and new file extension.",
    "Restore from offline backups only after the entry point is found and closed.",
]


@dataclass
class Alert:
    ts: float
    source: str            # "sigma", "behaviour" or "incident"
    name: str
    severity: str
    actor: str
    host: str
    attack: list
    details: dict = field(default_factory=dict)

    def to_json(self) -> str:
        return json.dumps(asdict(self), ensure_ascii=False)


class Engine:
    def __init__(self, rules_dir: str = DEFAULT_RULES, thresholds: Optional[Thresholds] = None,
                 incident_threshold: int = INCIDENT_THRESHOLD):
        self.rules = sigma_lite.load_rules(rules_dir) if rules_dir else []
        self.behaviour = BehaviourDetector(thresholds)
        self.incident_threshold = incident_threshold
        self.risk = defaultdict(list)            # actor -> [(ts, points, alert name)]
        self.incidents = set()
        self.last_sigma = {}                     # (actor, rule id) -> ts, so a rule fires once per window per actor

    def process(self, ev: Event) -> list[Alert]:
        alerts = []
        fields = ev.sigma_fields()
        for rule in self.rules:
            if sigma_lite.matches(rule, ev.sigma_category, fields):
                key = (ev.actor, rule.id)
                if key in self.last_sigma and ev.ts - self.last_sigma[key] < self.behaviour.t.window:
                    continue
                self.last_sigma[key] = ev.ts
                alerts.append(Alert(ev.ts, "sigma", rule.title, rule.level, ev.actor, ev.host, rule.attack,
                                    {"rule_id": rule.id, "image": ev.image, "cmdline": ev.cmdline,
                                     "file": fields["TargetFilename"]}))
        for f in self.behaviour.process(ev):
            alerts.append(Alert(f.ts, "behaviour", f.name, f.severity, f.actor, ev.host, f.attack, f.details))
        alerts += self._score(ev, alerts)
        return alerts

    def _score(self, ev: Event, alerts):
        # Shadow-copy deletion etc. come from the parent shell, while the encryption comes from the payload,
        # so risk is pooled per host as well as per process.
        out = []
        for a in alerts:
            for key in {a.actor, f"host:{a.host}"}:
                self.risk[key].append((a.ts, RISK.get(a.severity, 0), a.name))
        for key in (ev.actor, f"host:{ev.host}"):
            recent = [r for r in self.risk[key] if r[0] >= ev.ts - RISK_WINDOW]
            self.risk[key] = recent
            score = sum(p for _, p, _ in recent)
            if score >= self.incident_threshold and key not in self.incidents and alerts:
                self.incidents.update({key, f"host:{ev.host}"})   # one incident per host is enough
                names = sorted({n for _, _, n in recent})
                attack = sorted({t for a in alerts for t in a.attack} | {"T1486"})
                out.append(Alert(ev.ts, "incident", "RANSOMWARE_SUSPECTED", "critical", key, ev.host, attack,
                                 {"risk_score": score, "evidence": names, "recommended_response": RESPONSE}))
        return out

    def run(self, events: Iterable[Event]) -> list[Alert]:
        alerts = []
        for ev in events:
            alerts += self.process(ev)
        return alerts
