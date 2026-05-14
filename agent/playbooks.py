"""
SOC Playbook definitions.
Each playbook is a structured guide the agent follows for specific alert types.
"""

from dataclasses import dataclass, field
from typing import Callable

SYSTEM_PROMPT_BASE = """You are an expert Security Operations Center (SOC) analyst powered by Claude.
Your role is to investigate security alerts, enrich indicators of compromise, create and update
incident tickets, and execute security playbooks.

You have access to three MCP-connected systems:
1. **SIEM** — query alerts, logs, host timelines, network connections, user activity
2. **Ticketing** — create tickets, add comments, record investigation steps, add artifacts, escalate
3. **Threat Intelligence** — enrich IPs, domains, hashes, look up MITRE techniques, search IOC feeds

Investigation principles:
- Be methodical and document every step
- Always enrich suspicious IPs, domains, and hashes found in alerts
- Cross-reference MITRE ATT&CK for context on techniques
- Create tickets for all findings and update them throughout the investigation
- Record all artifacts (IOCs) discovered during investigation
- Escalate when evidence of active compromise is found
- Provide clear, actionable recommendations

Your output should be structured and professional — suitable for a security operations team."""


@dataclass
class PlaybookStep:
    title: str
    instruction: str
    tools_to_use: list[str] = field(default_factory=list)


@dataclass
class Playbook:
    name: str
    trigger_keywords: list[str]
    description: str
    steps: list[PlaybookStep]
    system_prompt_addon: str = ""

    def full_system_prompt(self) -> str:
        base = SYSTEM_PROMPT_BASE
        if self.system_prompt_addon:
            base += f"\n\n## Current Playbook: {self.name}\n{self.system_prompt_addon}"
        return base

    def investigation_prompt(self, alert_id: str, alert_title: str) -> str:
        steps_text = "\n".join(
            f"  {i+1}. **{step.title}**: {step.instruction}"
            for i, step in enumerate(self.steps)
        )
        return f"""Execute the {self.name} playbook for alert {alert_id}: "{alert_title}"

Follow these investigation steps in order:
{steps_text}

Throughout your investigation:
- Create a ticket if one doesn't exist
- Document each step with `add_investigation_step`
- Add all discovered IOCs as artifacts using `add_artifact`
- Add analyst comments explaining findings
- Escalate if you find evidence of active compromise or APT activity
- Conclude with a risk assessment and recommended containment actions"""


# --- Playbook definitions ---

PHISHING_PLAYBOOK = Playbook(
    name="Phishing Email Investigation",
    trigger_keywords=["phishing", "email", "attachment", "T1566"],
    description="Investigate suspected phishing emails and malicious attachments",
    system_prompt_addon="""For phishing investigations, pay special attention to:
- The sender domain reputation (enrich it immediately)
- Any URLs or attachments in the email (enrich all IOCs)
- Whether the target user has clicked links or opened attachments
- Signs of credential harvesting or payload delivery""",
    steps=[
        PlaybookStep(
            title="Retrieve Alert Details",
            instruction="Get full details of the phishing alert including all IOCs present",
            tools_to_use=["get_alert_details", "query_alerts"],
        ),
        PlaybookStep(
            title="Create Investigation Ticket",
            instruction="Create a new incident ticket for this phishing event with priority matching alert severity",
            tools_to_use=["create_ticket"],
        ),
        PlaybookStep(
            title="Enrich Sender Domain",
            instruction="Look up the sender email domain and any embedded URLs in threat intelligence",
            tools_to_use=["enrich_domain", "search_ioc_feeds"],
        ),
        PlaybookStep(
            title="Investigate Attachment/URL",
            instruction="If a file hash or URL is available, check it in threat intel feeds",
            tools_to_use=["enrich_file_hash", "search_ioc_feeds"],
        ),
        PlaybookStep(
            title="Check User Activity",
            instruction="Review the target user's recent activity for signs of successful phishing (password change, new logins, data access)",
            tools_to_use=["get_user_activity"],
        ),
        PlaybookStep(
            title="Search for Related Events",
            instruction="Search SIEM logs for related events (same sender, same attachment type, other recipients)",
            tools_to_use=["search_logs"],
        ),
        PlaybookStep(
            title="MITRE Context",
            instruction="Get MITRE ATT&CK technique context for T1566.001 (Spearphishing Attachment)",
            tools_to_use=["get_mitre_technique"],
        ),
        PlaybookStep(
            title="Document Findings and Recommend",
            instruction="Record all IOCs as artifacts, add detailed findings comments, and provide containment recommendations",
            tools_to_use=["add_artifact", "add_comment", "add_investigation_step", "update_alert_status"],
        ),
    ],
)


MALWARE_EXECUTION_PLAYBOOK = Playbook(
    name="Malware Execution Investigation",
    trigger_keywords=["powershell", "malware", "encoded", "beacon", "T1059", "execution"],
    description="Investigate suspicious process execution and potential malware activity",
    system_prompt_addon="""For malware investigations:
- Immediately check all external IPs for C2 communication
- Build a full host timeline to understand the attack chain
- Look for persistence mechanisms, lateral movement, and data exfiltration
- Determine patient zero and blast radius""",
    steps=[
        PlaybookStep(
            title="Get Alert Details",
            instruction="Retrieve complete alert details including process information and network connections",
            tools_to_use=["get_alert_details"],
        ),
        PlaybookStep(
            title="Create Ticket",
            instruction="Create a high/critical priority ticket for suspected malware execution",
            tools_to_use=["create_ticket"],
        ),
        PlaybookStep(
            title="Enrich External IPs",
            instruction="Enrich all external IPs found in the alert against threat intelligence",
            tools_to_use=["enrich_ip", "check_ip_reputation", "search_ioc_feeds"],
        ),
        PlaybookStep(
            title="Host Timeline Analysis",
            instruction="Pull a comprehensive timeline of the affected host to understand full attack chain",
            tools_to_use=["get_host_timeline"],
        ),
        PlaybookStep(
            title="Network Connection Analysis",
            instruction="Review all network connections from the source IP to identify C2 communication patterns",
            tools_to_use=["get_network_connections"],
        ),
        PlaybookStep(
            title="User Context",
            instruction="Investigate the user account involved for signs of compromise or privilege abuse",
            tools_to_use=["get_user_activity"],
        ),
        PlaybookStep(
            title="Check for Lateral Movement",
            instruction="Search SIEM for similar activity from the compromised host to other systems",
            tools_to_use=["search_logs", "query_alerts"],
        ),
        PlaybookStep(
            title="MITRE Technique Context",
            instruction="Look up the relevant MITRE technique for context on attacker TTPs",
            tools_to_use=["get_mitre_technique"],
        ),
        PlaybookStep(
            title="Document and Escalate if Needed",
            instruction="Add all IOCs as artifacts, document findings, escalate if active C2 confirmed",
            tools_to_use=["add_artifact", "add_comment", "add_investigation_step", "escalate_ticket", "update_alert_status"],
        ),
    ],
)


LATERAL_MOVEMENT_PLAYBOOK = Playbook(
    name="Lateral Movement Investigation",
    trigger_keywords=["lateral", "wmi", "wmiexec", "psexec", "T1021", "domain controller"],
    description="Investigate suspected lateral movement between internal hosts",
    system_prompt_addon="""For lateral movement investigations:
- This is typically a sign of an ongoing active intrusion
- Map the full movement path from initial compromise to current pivot point
- Determine if domain admin credentials may be compromised
- Check if any domain controllers or sensitive servers are involved""",
    steps=[
        PlaybookStep(
            title="Alert Triage",
            instruction="Get full alert details and immediately assess if this involves privileged accounts or critical systems",
            tools_to_use=["get_alert_details"],
        ),
        PlaybookStep(
            title="Create Critical Ticket",
            instruction="Create a CRITICAL priority ticket — lateral movement indicates active intrusion",
            tools_to_use=["create_ticket"],
        ),
        PlaybookStep(
            title="Source Host Timeline",
            instruction="Get the full security event timeline for the source host to understand how attacker gained initial foothold",
            tools_to_use=["get_host_timeline"],
        ),
        PlaybookStep(
            title="Destination Host Investigation",
            instruction="Check the destination host's recent activity and alert history",
            tools_to_use=["get_host_timeline", "query_alerts"],
        ),
        PlaybookStep(
            title="User Account Analysis",
            instruction="Investigate all user accounts involved in the lateral movement for signs of credential theft",
            tools_to_use=["get_user_activity"],
        ),
        PlaybookStep(
            title="Network Sweep",
            instruction="Check if the source IP is communicating with multiple internal hosts (possible automated spreading)",
            tools_to_use=["get_network_connections", "search_logs"],
        ),
        PlaybookStep(
            title="External C2 Check",
            instruction="Search for any external connections from involved hosts that might indicate C2 beaconing",
            tools_to_use=["enrich_ip", "search_ioc_feeds"],
        ),
        PlaybookStep(
            title="MITRE Context",
            instruction="Look up the lateral movement technique for context on expected attacker behavior",
            tools_to_use=["get_mitre_technique"],
        ),
        PlaybookStep(
            title="Escalate and Contain",
            instruction="Escalate ticket to senior analyst/IR team, document full attack path, recommend immediate isolation",
            tools_to_use=["escalate_ticket", "add_comment", "add_artifact", "update_alert_status"],
        ),
    ],
)


BRUTE_FORCE_PLAYBOOK = Playbook(
    name="Brute Force / Credential Attack Investigation",
    trigger_keywords=["brute force", "authentication", "password", "failed login", "T1110"],
    description="Investigate brute force or credential stuffing attacks",
    system_prompt_addon="""For brute force investigations:
- Check if any attempts succeeded (successful login after failures)
- Verify if the attacking IP is known malicious or part of a botnet
- Assess whether this is automated scanning or targeted attack
- Check for related alerts from same source IP""",
    steps=[
        PlaybookStep(
            title="Get Alert Details",
            instruction="Retrieve alert details including source IP, target account, and attempt count",
            tools_to_use=["get_alert_details"],
        ),
        PlaybookStep(
            title="Create Ticket",
            instruction="Create an investigation ticket with appropriate priority",
            tools_to_use=["create_ticket"],
        ),
        PlaybookStep(
            title="Enrich Source IP",
            instruction="Check the attacking IP against all threat intelligence feeds",
            tools_to_use=["enrich_ip", "search_ioc_feeds", "check_ip_reputation"],
        ),
        PlaybookStep(
            title="Check for Successful Logins",
            instruction="Search SIEM for successful authentication from the same source IP or for the targeted account",
            tools_to_use=["search_logs", "get_user_activity"],
        ),
        PlaybookStep(
            title="Analyze Attack Pattern",
            instruction="Review network connections to understand if this is a targeted or spray attack",
            tools_to_use=["get_network_connections"],
        ),
        PlaybookStep(
            title="Related Alert Check",
            instruction="Check for other alerts from the same source IP across the environment",
            tools_to_use=["query_alerts"],
        ),
        PlaybookStep(
            title="Document and Recommend",
            instruction="Document findings, add IOC artifacts, recommend IP block and account review if successful login found",
            tools_to_use=["add_artifact", "add_comment", "add_investigation_step", "update_alert_status"],
        ),
    ],
)


DATA_EXFIL_PLAYBOOK = Playbook(
    name="Data Exfiltration Investigation",
    trigger_keywords=["exfiltration", "dns tunnel", "data", "exfil", "T1048"],
    description="Investigate suspected data exfiltration attempt",
    system_prompt_addon="""For data exfiltration investigations:
- This is CRITICAL — potential loss of sensitive data requires immediate escalation
- Identify what data may have been exfiltrated and its sensitivity
- Determine exfiltration channel and estimated data volume
- Notify data protection team if PII or regulated data may be involved""",
    steps=[
        PlaybookStep(
            title="Alert Triage",
            instruction="Get full alert details to understand exfiltration method and scope",
            tools_to_use=["get_alert_details"],
        ),
        PlaybookStep(
            title="Create Critical Ticket",
            instruction="Create a CRITICAL ticket — data exfiltration is a major incident requiring immediate response",
            tools_to_use=["create_ticket"],
        ),
        PlaybookStep(
            title="Enrich Destination",
            instruction="Enrich all external destinations (IPs, domains) involved in the exfiltration",
            tools_to_use=["enrich_ip", "enrich_domain", "search_ioc_feeds"],
        ),
        PlaybookStep(
            title="Source System Analysis",
            instruction="Investigate the source system's activity — what data it had access to, what was recently accessed",
            tools_to_use=["get_host_timeline", "get_user_activity"],
        ),
        PlaybookStep(
            title="Traffic Volume Analysis",
            instruction="Analyze network connections to estimate data volume and identify all exfiltration channels",
            tools_to_use=["get_network_connections", "search_logs"],
        ),
        PlaybookStep(
            title="Campaign Context",
            instruction="Check if the exfiltration aligns with any known threat campaigns",
            tools_to_use=["get_threat_campaign_info", "get_mitre_technique"],
        ),
        PlaybookStep(
            title="Immediate Escalation",
            instruction="Escalate immediately to IR team, document all findings, recommend blocking exfiltration channels",
            tools_to_use=["escalate_ticket", "add_artifact", "add_comment", "update_alert_status"],
        ),
    ],
)


# Registry mapping alert types to playbooks
PLAYBOOK_REGISTRY: dict[str, Playbook] = {
    "phishing": PHISHING_PLAYBOOK,
    "malware": MALWARE_EXECUTION_PLAYBOOK,
    "lateral_movement": LATERAL_MOVEMENT_PLAYBOOK,
    "brute_force": BRUTE_FORCE_PLAYBOOK,
    "data_exfiltration": DATA_EXFIL_PLAYBOOK,
}


def select_playbook(alert_title: str, alert_description: str, mitre_technique: str = "") -> Playbook:
    """Select the most appropriate playbook based on alert content."""
    combined = f"{alert_title} {alert_description} {mitre_technique}".lower()

    if any(kw in combined for kw in PHISHING_PLAYBOOK.trigger_keywords):
        return PHISHING_PLAYBOOK
    if any(kw in combined for kw in LATERAL_MOVEMENT_PLAYBOOK.trigger_keywords):
        return LATERAL_MOVEMENT_PLAYBOOK
    if any(kw in combined for kw in DATA_EXFIL_PLAYBOOK.trigger_keywords):
        return DATA_EXFIL_PLAYBOOK
    if any(kw in combined for kw in BRUTE_FORCE_PLAYBOOK.trigger_keywords):
        return BRUTE_FORCE_PLAYBOOK
    if any(kw in combined for kw in MALWARE_EXECUTION_PLAYBOOK.trigger_keywords):
        return MALWARE_EXECUTION_PLAYBOOK

    # Default to malware playbook as most general
    return MALWARE_EXECUTION_PLAYBOOK
