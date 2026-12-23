# SOC Analyst Investigation Report: Encoded PowerShell Execution (Rule 100100)

## 1. Executive Summary
An authorized attack simulation was conducted on a monitored Windows 11 endpoint (`SOC-SERVER`) to validate custom SIEM detection engineering. A Base64-encoded PowerShell command was executed and successfully detected by a custom Wazuh rule (**Rule 100100**, Severity **Level 12**), mapped to **MITRE ATT&CK T1059.001**.

| Field | Detail |
| :--- | :--- |
| **Alert ID / Rule** | Wazuh Rule `100100` (Level 12 - High) |
| **Endpoint** | `SOC-SERVER` (Windows 11, Agent ID: `001`) |
| **Telemetry Source** | `Microsoft-Windows-Sysmon/Operational` (Event ID 1) |
| **MITRE ATT&CK** | `T1059.001` — Command and Scripting Interpreter: PowerShell |
| **Classification** | Authorized Test Activity (Benign / True Positive Detection) |
| **Status** | Closed |

---

## 2. Detection Engineering & Rule Logic
To move beyond default SIEM alerting, a custom XML detection rule was authored in `/var/ossec/etc/rules/local_rules.xml` on the Wazuh Manager:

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

### Troubleshooting: Rule Shadowing Resolution
* **Initial Issue:** When first deployed with `<if_sid>61603</if_sid>`, Rule `100100` did not trigger.
* **Root Cause:** Wazuh's higher-priority built-in Sysmon rules (**`92032`**, **`92057`**, and **`92213`**) captured the process creation event before the custom rule could evaluate it.
* **Duplicate Rule Fix:** During iteration, `wazuh-analysisd -t` flagged `WARNING: (7612): Rule ID '100100' is duplicated`. Removing the older block and consolidating into a single rule resolved the warning.
* **Resolution:** Chaining all parent rule IDs (`61603,92032,92057,92213`) inside `<if_sid>` enabled Rule `100100` to override built-in rules cleanly.

---

## 3. Observed Event & Payload Analysis
The following encoded command was executed on `SOC-SERVER`:

```powershell
powershell.exe -EncodedCommand VwByAGkAdABlAC0ATwB1AHQAcAB1AHQAIAAiAFMATwBDAC0ATABhAGIAIABUAGUAcwB0ACIA
```

* **Encoding Format:** Base64 (UTF-16LE, standard for PowerShell `-EncodedCommand`)
* **Decoded Command:** `Write-Output "SOC-Lab Test"`
* **Behavioral Assessment:** The command simply printed a benign test string to the terminal. No network connections, file drops, registry modifications, or persistence mechanisms were observed.

---

## 4. Triage & Verdict
* **Verdict:** True Positive (Detection worked as designed) / Benign Authorized Activity.
* **Why It Matters:** In a real environment, encoded PowerShell is commonly used by adversaries to bypass basic signature checks and obfuscate malicious downloads or living-off-the-land scripts.
* **Recommended Production Actions (If Unauthorized):**
  1. Isolate the affected host from the network.
  2. Decode the full Base64 payload and inspect parent/child process trees in Sysmon.
  3. Check PowerShell Script Block Logging (Event ID 4104) for additional deobfuscated commands.
  4. Review user account activity and recent authentication logs.

---

## 5. Outcome
* **Alert Status:** Closed
* **Documentation Complete:** Rule verified, syntax validated (`wazuh-analysisd -t`), and detection confirmed in Wazuh Threat Hunting dashboard.
