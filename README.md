# wazuh-sysmon-powershell-detection
SOC Analyst Home Lab: Detecting suspicious encoded PowerShell execution on Windows 11 using Sysmon64, Wazuh SIEM, and custom XML detection rules.


## Project Overview
This project moves beyond out-of-the-box SIEM alerting into custom detection engineering. It configures **Sysmon64** operational log ingestion on a Windows 11 endpoint (`SOC-SERVER`), builds a custom Wazuh detection rule (`Rule 100100`) to catch obfuscated PowerShell commands, and documents the troubleshooting process required to overcome built-in rule shadowing.

## Lab Environment
- **SIEM / Manager:** Wazuh Manager (Kali Linux)
- **Endpoint:** Windows 11 (`SOC-SERVER`, Agent ID: `001`)
- **Telemetry:** Microsoft-Windows-Sysmon/Operational (Event ID 1 - Process Creation)
- **Configuration:** `ossec.conf` (Agent) & `/var/ossec/etc/rules/local_rules.xml` (Manager)
- **Custom Detection Rule:** Rule `100100` (Level 12)
- **MITRE ATT&CK Mapping:** `T1059.001` — Command and Scripting Interpreter: PowerShell

## Detection Engineering & Troubleshooting
During testing, the initial custom rule (`<if_sid>61603</if_sid>`) did not fire because Wazuh's higher-priority built-in Sysmon rules (**`92032`**, **`92057`**, and **`92213`**) captured the event first.

By inspecting the triggered alerts and chaining the parent rule IDs directly:
```xml
<group name="windows,sysmon,powershell,">
  <rule id="100100" level="12">
    <if_sid>61603,92032,92057,92213</if_sid>
    <field name="win.eventdata.commandLine" type="pcre2">(?i)(-enc|-encodedcommand)</field>
    <description>Suspicious Encoded PowerShell Execution Detected</description>
    <mitre>
      <id>T1059.001</id>
    </mitre>
  </rule>
</group>
```
The rule syntax was validated with `wazuh-analysisd -t` and reloaded cleanly via `systemctl restart wazuh-manager`.

## Attack Simulation & Triage
A harmless Base64-encoded PowerShell command was executed on `SOC-SERVER`:
```powershell
powershell.exe -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABhAGIAIABUAGUAcwB0ACIA
```
- **Decoded Payload (UTF-16LE):** `Write-Output "SOC-Lab Test"`
- **Alert Result:** Triggered **Rule 100100 (Level 12)** — *Suspicious Encoded PowerShell Execution Detected*
- **Classification:** Authorized Test Activity (Benign)
- **Status:** Closed

## Full Investigation Report
[Read the complete SOC Analyst Investigation Report](docs/investigation-report.md)

## Lab Screenshots

### 1. Sysmon Log Ingestion (`ossec.conf`)
![Sysmon Localfile Config](01-ossec-sysmon-config.png)

### 2. Custom Detection Rule (`Rule 100100` — Level 12)
![Wazuh Rule 100100 Details](02-rule-100100-details.png)

### 3. Encoded PowerShell Simulation (`SOC-SERVER`)
![PowerShell Execution Test](03-powershell-execution.png)

### 4. Wazuh Alert — Rule 100100 Fired on `SOC-SERVER`
![Wazuh Rule 100100 Alert](04-wazuh-rule-100100-alert.png)

## Skills Demonstrated
- Endpoint Telemetry Integration (Sysmon64 + Wazuh Agent)
- Custom SIEM Detection Rule Writing (XML / PCRE2)
- Rule Shadowing & Parent/Child Hierarchy Troubleshooting
- Base64 / UTF-16LE Payload Decoding & Triage
- MITRE ATT&CK Mapping (`T1059.001`)
- Incident Documentation & Reporting
