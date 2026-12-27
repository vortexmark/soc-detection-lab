# Building the lab

A small home SOC that fits on one laptop with 16 GB of RAM: a Wazuh SIEM, one Windows victim VM with Sysmon, and the Python detector from this repo.

```
 ┌──────────────────────────── host-only network (no internet for the victim) ────────────────────────────┐
 │                                                                                                         │
 │  ┌───────────────────────┐   Sysmon events   ┌─────────────────────────────┐   alerts.json   ┌────────┐ │
 │  │ Windows 10/11 VM      │ ────────────────► │ Wazuh (Docker, single node) │ ──────────────► │detector│ │
 │  │ Sysmon + Wazuh agent  │   agent → 1514    │ manager · indexer · dashboard│                 │ (this) │ │
 │  │ SRBS sandbox folder   │                   └─────────────────────────────┘                 └────────┘ │
 │  └───────────────────────┘                                                                              │
 └─────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

> **Safety:** only ever run simulators such as SRBS inside the VM, on a host-only network, against a dedicated sandbox folder, with a clean snapshot to roll back to. Never on your own machine or a university or NGO network.

## 1. Wazuh SIEM (Docker)

On Linux, or Windows with WSL2 and Docker Desktop, with 8 GB free for Docker:

```bash
git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.1   # use the latest 4.x tag
cd wazuh-docker/single-node
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```

Open `https://localhost`. The default user is `admin`, with the password in `docker-compose.yml`. **Change it.**

Load the custom rules:

```bash
docker cp ../../soc-detection-lab/rules/wazuh/ransomware_rules.xml single-node-wazuh.manager-1:/var/ossec/etc/rules/
docker exec single-node-wazuh.manager-1 /var/ossec/bin/wazuh-control restart
```

## 2. Windows victim VM

1. In VirtualBox or VMware, create a Windows 10/11 VM (Microsoft's free evaluation ISO is fine) on a **host-only** adapter.
2. Take a snapshot called `clean`.
3. Install **Sysmon** from Microsoft Sysinternals with a community config:
   ```powershell
   # SwiftOnSecurity's config is a good, well-commented starting point
   Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile sysmon.xml
   .\Sysmon64.exe -accepteula -i sysmon.xml
   ```
   Make sure **FileCreate (event 11)** is logged for your sandbox folder. Add this inside `<FileCreate onmatch="include">`:
   `<TargetFilename condition="begin with">C:\SRBS\sandbox</TargetFilename>`, then run `Sysmon64.exe -c sysmon.xml`.
4. Install the **Wazuh agent** (Wazuh dashboard → *Agents* → *Deploy new agent*, and point it at the host-only IP of the Docker host).

## 3. Forward Sysmon to Wazuh

In `C:\Program Files (x86)\ossec-agent\ossec.conf`, add:

```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restart the agent with `Restart-Service WazuhSvc`. In the dashboard, *Threat Hunting* should now show `sysmon_event1` events.

## 4. Test the rules safely (no malware needed)

Every rule can be triggered with harmless commands in the VM. Each one fails or does nothing on a VM without backups, but Sysmon still logs the command line:

| Rule | Harmless trigger (run in an admin prompt **in the VM**) |
|---|---|
| 100100 shadow copies | `vssadmin delete shadows /for=Z: /quiet` (there is no Z: drive, so it fails, but the command line is logged) |
| 100102 bcdedit | `bcdedit /enum` does **not** fire; to test, run it on a snapshot you'll revert: `bcdedit /set {current} recoveryenabled no`, then revert the snapshot |
| 100110 service stop | `net stop VSS` (VSS restarts on demand) |
| 100120 log clear | `wevtutil cl Application` (fine on a lab VM) |
| 100130 / 100131 ransom notes | `echo test > C:\SRBS\sandbox\a\HOW_TO_RECOVER_FILES.txt`, repeated in 3 folders |
| 100132 canary | run `python -m detector watch C:\SRBS\sandbox` once to plant canaries, then edit one |

Then run SRBS in the sandbox folder and watch both Wazuh and the detector.

## 5. Run the detector on Wazuh's alerts

```bash
# on the Docker host
docker exec single-node-wazuh.manager-1 tail -n 5000 /var/ossec/logs/alerts/alerts.json > alerts.json
python -m detector replay alerts.json
```

Or live, inside the VM, on the sandbox folder (this mode does not need Sysmon):

```powershell
pip install -r requirements.txt
python -m detector watch C:\SRBS\sandbox
```
