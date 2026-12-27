# SOC detection lab: ransomware behaviour

I wrote Sigma rules, matching Wazuh rules and a small Python engine that spot the signs of ransomware in Windows telemetry. It is the defensive side of my Safe Ransomware Behaviour Simulator (a separate project, not in this repo).

## What is here

| Path | What it is |
|---|---|
| `rules/sigma/` | 7 Sigma rules for the preparation steps (shadow copy deletion, recovery disabled, logs cleared and so on) |
| `rules/wazuh/` | The same logic as Wazuh rules, plus correlation rules |
| `detector/` | Python engine: runs the Sigma rules, watches for high-entropy writes, bulk renames, ransom-note spread and canary files, and scores risk per process and host |
| `samples/` | Synthetic telemetry: a normal workday, a ransomware run, a few Wazuh-format events |
| `lab/README.md` | How to build the lab with Wazuh in Docker and a Windows VM with Sysmon |
| `docs/coverage.md` | MITRE ATT&CK coverage and known gaps |
| `tests/` | 19 tests |

## Run it

```bash
pip install -r requirements.txt
python -m detector rules
python -m detector replay samples/ransomware_simulation.jsonl   # exit code 2 = incident
python -m detector replay samples/benign_workday.jsonl          # exit code 0
python -m detector watch path/to/a/sandbox                      # live folder watch with canary files
pip install -r requirements-dev.txt
python -m pytest -q
```

## Status

The 19 tests pass. On the sample data the ransomware run raises an incident and the normal workday does not.

## Limits

- The samples are synthetic. These results say nothing about detection rates against real malware.
- The normal-workday sample still raises one medium alert (the backup job).
- The repo holds no recorded results from a live Wazuh run.
- `sigma_lite.py` supports only the part of Sigma that these rules use.
- The Sigma and Wazuh rules are Windows only, and renamed system binaries evade them.

Only run simulators inside an isolated virtual machine.

Mark Njuguna Wambugu. MIT licence.
