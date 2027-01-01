# SOC detection lab: map

Read this file first, then open only the files you need.

**What it is:** Sigma rules, Wazuh rules and a Python engine that spot ransomware behaviour in Windows logs.

## Where to look

| To work on | Go to |
|---|---|
| Sigma rules | `rules/sigma` |
| Wazuh rules | `rules/wazuh/ransomware_rules.xml` |
| Detection engine | `detector/engine.py`, `detector/behaviour.py`, `detector/sigma_lite.py` |
| Live folder watch | `detector/watch.py` |
| Sample logs | `samples`, `scripts/make_samples.py` |
| Lab setup | `lab/README.md` |
| ATT&CK coverage | `docs/coverage.md` |
| Tests | `tests/test_detector.py` |

## Run

`pip install -r requirements.txt`, then `python -m detector replay samples/ransomware_simulation.jsonl`. Tests: `python -m pytest -q`.

## Keep in mind

- Samples are synthetic. Do not claim real-world detection rates.
- The attack side is the SRBS project, in its own repo.
- Update this map when files move.
