# SOC Playbooks

Five built-in playbooks are defined in `agent/playbooks.py`:

| Playbook | Trigger Keywords | Description |
|---|---|---|
| Phishing Email Investigation | phishing, email, attachment, T1566 | Investigate suspicious emails and malicious attachments |
| Malware Execution Investigation | powershell, malware, encoded, T1059 | Investigate suspicious process execution |
| Lateral Movement Investigation | lateral, wmi, wmiexec, T1021 | Investigate host-to-host movement by attackers |
| Brute Force Investigation | brute force, authentication, T1110 | Investigate credential attacks |
| Data Exfiltration Investigation | exfiltration, dns tunnel, T1048 | Investigate suspected data theft |

## Adding Custom Playbooks

```python
from agent.playbooks import Playbook, PlaybookStep, PLAYBOOK_REGISTRY

my_playbook = Playbook(
    name="Ransomware Response",
    trigger_keywords=["ransomware", "encrypted", "T1486"],
    description="Investigate and contain ransomware activity",
    steps=[
        PlaybookStep(
            title="Isolate Affected Host",
            instruction="Identify scope of encryption and affected hosts",
            tools_to_use=["get_host_timeline", "query_alerts"],
        ),
        # ... more steps
    ],
)

PLAYBOOK_REGISTRY["ransomware"] = my_playbook
```
