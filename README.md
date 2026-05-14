# Agentic SOC with MCP

An agentic security operations center prototype that connects MCP servers to simulated SIEM and ticketing workflows. A Claude-powered analyst autonomously investigates alerts, enriches IOCs, and executes structured playbooks.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                   SOC Agent (Claude)                     │
│          Adaptive Thinking + Tool Use Loop               │
└────────────────┬──────────────┬──────────────────────────┘
                 │              │
     ┌───────────┼──────────────┼───────────┐
     ▼           ▼              ▼           ▼
  SIEM MCP   Ticketing MCP  Threat Intel MCP
  ─────────  ─────────────  ───────────────
  Alerts     Create tickets  Enrich IPs
  Log search Add comments    Enrich domains
  Host times Artifacts/IOCs  Hash lookup
  Net conns  Escalation      MITRE ATT&CK
  User activ Status updates  IOC feed search
```

## MCP Servers

### SIEM Server (`mcp_servers/siem_server.py`)
Simulates a Splunk/Elastic SIEM with:
- Alert querying with multi-field filters
- Raw log search
- Host security event timelines
- Network connection history
- User activity analysis

### Ticketing Server (`mcp_servers/ticketing_server.py`)
Simulates Jira/ServiceNow with:
- Ticket creation and lifecycle management
- Investigation step documentation
- IOC/artifact tracking
- One-click escalation

### Threat Intelligence Server (`mcp_servers/threat_intel_server.py`)
Simulates VirusTotal/MISP/OTX with:
- IP, domain, and file hash enrichment
- Multi-feed IOC search
- MITRE ATT&CK technique lookup
- Threat campaign intelligence

## Playbooks

Five built-in investigation playbooks with step-by-step guidance:

| Playbook | Trigger |
|---|---|
| Phishing Email Investigation | email, attachment, T1566 |
| Malware Execution Investigation | powershell, encoded, T1059 |
| Lateral Movement Investigation | wmi, wmiexec, T1021 |
| Brute Force Investigation | brute force, T1110 |
| Data Exfiltration Investigation | dns tunnel, exfil, T1048 |

## Quick Start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Set API key

```bash
export ANTHROPIC_API_KEY=your-key-here
# or copy .env.example to .env and fill in the key
```

### 3. Run

```bash
# Full demo
python main.py demo

# SOC dashboard overview
python main.py dashboard

# Investigate a specific alert
python main.py investigate ALERT-2024-004

# Auto-triage all new alerts
python main.py triage

# Free-form analyst chat
python main.py chat
```

## Key Design Decisions

- **Adaptive Thinking**: Uses `claude-opus-4-7` with `thinking: {type: "adaptive"}` for complex multi-step reasoning about security events
- **Playbook Selection**: Auto-selects the most appropriate playbook based on alert title, description, and MITRE technique
- **Direct MCP Integration**: Tool calls route directly to MCP server Python modules (simulating what a real MCP client would do over stdio/SSE transport)
- **Artifact Tracking**: Every IOC discovered during investigation is logged as a ticket artifact for reporting
- **Escalation Logic**: Agent escalates automatically when evidence of active APT activity or data exfiltration is confirmed

## Extending

### Add a custom playbook

```python
from agent.playbooks import Playbook, PlaybookStep, PLAYBOOK_REGISTRY

ransomware_playbook = Playbook(
    name="Ransomware Response",
    trigger_keywords=["ransomware", "encrypted", "T1486"],
    description="Investigate and contain ransomware",
    steps=[
        PlaybookStep(
            title="Assess Scope",
            instruction="Identify all encrypted hosts and patient zero",
            tools_to_use=["query_alerts", "get_host_timeline"],
        ),
    ],
)
PLAYBOOK_REGISTRY["ransomware"] = ransomware_playbook
```

### Connect to a real SIEM

Replace the mock data generators in `mcp_servers/siem_server.py` with actual API calls to Splunk, Elastic, or Microsoft Sentinel. The tool interface stays identical — only the implementation changes.

### Connect real MCP servers

Use `mcp.ClientSession` with stdio or SSE transport to connect to live MCP servers instead of importing the server modules directly.

## Sample Alert Dataset

Five pre-loaded alerts covering the full attack lifecycle:
- `ALERT-2024-001`: PowerShell C2 beacon (WORKSTATION-042 → 185.220.101.47)
- `ALERT-2024-002`: SSH brute force (203.0.113.88 → AUTH-SERVER-01)
- `ALERT-2024-003`: DNS exfiltration (DB-SERVER-03 → evil-domain.com)
- `ALERT-2024-004`: Phishing email with macro dropper
- `ALERT-2024-005`: WMI lateral movement to domain controller
# agentic-soc-mcp
