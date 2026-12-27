"""A deliberately small Sigma evaluator, enough to run the rules in rules/sigma/ against events in Python.

Supported: field modifiers contains / startswith / endswith / all, value lists (OR), lists of maps (OR),
conditions "selection", "all of selection_*", "1 of selection_*", "a and b", "a or b", "not a".
For the full language, convert the rules with pySigma / sigma-cli into your SIEM's query language instead.
Matching is case-insensitive, as in Sigma.
"""
from __future__ import annotations

import fnmatch
import glob
import os
import re
from dataclasses import dataclass

import yaml


@dataclass
class Rule:
    id: str
    title: str
    level: str
    category: str
    tags: list
    detection: dict
    condition: str
    path: str

    @property
    def attack(self):
        return [t.split(".", 1)[1].upper() for t in self.tags if re.match(r"attack\.t\d", t)]


def load_rules(folder: str):
    rules = []
    for p in sorted(glob.glob(os.path.join(folder, "*.yml"))):
        with open(p, encoding="utf-8") as f:
            d = yaml.safe_load(f)
        det = dict(d["detection"])
        cond = det.pop("condition")
        rules.append(Rule(d["id"], d["title"], d.get("level", "medium"), d["logsource"].get("category", ""),
                          d.get("tags", []), det, cond, p))
    return rules


def _match_value(actual, expected, mods) -> bool:
    a, e = str(actual or "").lower(), str(expected).lower()
    if "contains" in mods:
        return e in a
    if "startswith" in mods:
        return a.startswith(e)
    if "endswith" in mods:
        return a.endswith(e)
    if "*" in e or "?" in e:
        return fnmatch.fnmatchcase(a, e)
    return a == e


def _match_map(fields: dict, spec: dict) -> bool:
    for key, expected in spec.items():
        name, *mods = key.split("|")
        values = expected if isinstance(expected, list) else [expected]
        hits = [_match_value(fields.get(name), v, mods) for v in values]
        if not (all(hits) if "all" in mods else any(hits)):
            return False
    return True


def _match_selection(fields: dict, sel) -> bool:
    if isinstance(sel, list):                       # list of maps -> OR
        return any(_match_map(fields, m) for m in sel)
    return _match_map(fields, sel)


def _eval_condition(cond: str, results: dict) -> bool:
    def quant(m):
        q, pattern = m.group(1), m.group(2)
        names = [n for n in results if fnmatch.fnmatchcase(n, pattern)]
        vals = [results[n] for n in names]
        ok = all(vals) if q == "all" else any(vals)
        return " True " if (ok and vals) else " False "
    expr = re.sub(r"\b(all|1) of ([\w*]+)", quant, cond)
    for name in sorted(results, key=len, reverse=True):
        expr = re.sub(rf"\b{re.escape(name)}\b", f" {results[name]} ", expr)
    if not re.fullmatch(r"[\s()]*((True|False|and|or|not)[\s()]*)*", expr):
        raise ValueError(f"unsupported Sigma condition: {cond!r}")
    # The expression can only contain True/False/and/or/not and brackets (checked above).
    return bool(eval(expr, {"__builtins__": {}}, {}))  # nosec B307


def matches(rule: Rule, category: str, fields: dict) -> bool:
    if rule.category and rule.category != category:
        return False
    results = {name: _match_selection(fields, sel) for name, sel in rule.detection.items()}
    return _eval_condition(rule.condition, results)
