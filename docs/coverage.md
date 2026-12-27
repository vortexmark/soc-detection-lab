# MITRE ATT&CK coverage

| Tactic | Technique | Detection | Where | Level |
|---|---|---|---|---|
| Impact | T1490 Inhibit System Recovery | vssadmin / WMIC / PowerShell shadow-copy deletion | Sigma, Wazuh 100100-100101 | high |
| Impact | T1490 Inhibit System Recovery | bcdedit disables recovery | Sigma, Wazuh 100102 | high |
| Impact | T1490 Inhibit System Recovery | wbadmin deletes backups | Sigma, Wazuh 100103 | high |
| Impact | T1489 Service Stop | Backup / VSS services stopped | Sigma, Wazuh 100110 | medium |
| Defense Evasion | T1070.001 Clear Windows Event Logs | wevtutil cl / Clear-EventLog | Sigma, Wazuh 100120 | high |
| Impact | T1486 Data Encrypted for Impact | Ransom-note file names | Sigma, Wazuh 100130 | medium |
| Impact | T1486 Data Encrypted for Impact | Same note in 3+ folders within 2 min | Python `ransom_note_spread`, Wazuh 100131 | critical |
| Impact | T1486 Data Encrypted for Impact | Canary (decoy) file touched | Sigma, Python, Wazuh 100132 | critical |
| Impact | T1486 Data Encrypted for Impact | 10+ high-entropy writes (≥ 7.5 bits/byte) in 30 s, compressed formats excluded | Python `high_entropy_writes` | high |
| Impact | T1486 Data Encrypted for Impact | 15+ renames to one new extension in 30 s | Python `bulk_extension_change` | high |
| Impact | T1486 / T1485 | 40+ file changes by one process in 30 s | Python `mass_file_modification` | medium |
| — | Correlation | Risk score ≥ 100 per process or host in 5 min → `RANSOMWARE_SUSPECTED` | Python engine, Wazuh 100150 | critical |

## Known gaps

- **Intermittent encryption.** Strains that encrypt only every Nth block of a file keep entropy lower. Bulk renames and canaries still catch most of them.
- **No extension change.** Some families keep the original name. Entropy and canaries still apply.
- **Slow and low.** A payload that encrypts one file a minute stays under every window threshold. Canaries are the backstop.
- **Living off the land with renamed binaries.** The Sigma rules key on the image name. A copied, renamed `vssadmin.exe` evades them; adding Sysmon's `OriginalFileName` field to the rules would close this.
- **Linux and macOS.** Only the Python behaviour engine and the watcher are cross-platform; the Sigma and Wazuh rules are Windows-only.

## Tuned false positive

`samples/benign_workday.jsonl` contains a nightly backup agent writing 80 `.zip` files a minute. It raises one medium `mass_file_modification`, but not `high_entropy_writes`, because `.zip` is on the compressed-format list, and it does not become an incident. In production you would add the agent's signed image path to an allowlist.
