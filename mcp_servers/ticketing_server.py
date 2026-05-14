"""
Ticketing MCP Server — simulates Jira/ServiceNow integration.
Exposes tools for creating, updating, and querying incident tickets.
"""

import json
import uuid
from datetime import datetime
from pathlib import Path

try:
    from mcp.server.fastmcp import FastMCP
    _MCP_AVAILABLE = True
except ImportError:
    _MCP_AVAILABLE = False
    class FastMCP:  # type: ignore
        def __init__(self, name: str): pass
        def tool(self): return lambda fn: fn
        def run(self, **_): pass

DATA_DIR = Path(__file__).parent.parent / "data"

mcp = FastMCP("Ticketing Server")


def _load_tickets() -> list[dict]:
    with open(DATA_DIR / "mock_tickets.json") as f:
        return json.load(f)


def _save_tickets(tickets: list[dict]) -> None:
    with open(DATA_DIR / "mock_tickets.json", "w") as f:
        json.dump(tickets, f, indent=2)


@mcp.tool()
def create_ticket(
    title: str,
    description: str,
    priority: str,
    alert_id: str = "",
    assignee: str = "analyst_team",
    labels: str = "",
) -> str:
    """
    Create a new incident ticket.

    Args:
        title: Short descriptive title for the ticket
        description: Detailed description of the incident
        priority: Ticket priority (critical/high/medium/low)
        alert_id: Associated SIEM alert ID (optional)
        assignee: Team or individual to assign the ticket to
        labels: Comma-separated labels (e.g., 'malware,ransomware,phishing')
    """
    valid_priorities = ["critical", "high", "medium", "low"]
    if priority not in valid_priorities:
        return json.dumps({"error": f"Invalid priority. Must be one of: {valid_priorities}"})

    tickets = _load_tickets()
    ticket_id = f"TICKET-{100 + len(tickets) + 1}"
    now = datetime.utcnow().isoformat() + "Z"

    new_ticket = {
        "id": ticket_id,
        "alert_id": alert_id,
        "title": title,
        "description": description,
        "status": "open",
        "priority": priority,
        "assignee": assignee,
        "labels": [l.strip() for l in labels.split(",") if l.strip()],
        "created_at": now,
        "updated_at": now,
        "comments": [],
        "investigation_steps": [],
        "artifacts": [],
    }

    tickets.append(new_ticket)
    _save_tickets(tickets)

    return json.dumps({
        "success": True,
        "ticket_id": ticket_id,
        "ticket": new_ticket,
    }, indent=2)


@mcp.tool()
def get_ticket(ticket_id: str) -> str:
    """
    Retrieve a ticket by its ID.

    Args:
        ticket_id: The unique ticket identifier (e.g., TICKET-101)
    """
    tickets = _load_tickets()
    for ticket in tickets:
        if ticket["id"] == ticket_id:
            return json.dumps(ticket, indent=2)
    return json.dumps({"error": f"Ticket {ticket_id} not found"})


@mcp.tool()
def update_ticket_status(
    ticket_id: str,
    new_status: str,
    resolution_note: str = "",
) -> str:
    """
    Update the status of an existing ticket.

    Args:
        ticket_id: The unique ticket identifier
        new_status: New status (open/in_progress/pending/closed)
        resolution_note: Optional resolution or closure note
    """
    valid_statuses = ["open", "in_progress", "pending", "closed"]
    if new_status not in valid_statuses:
        return json.dumps({"error": f"Invalid status. Must be one of: {valid_statuses}"})

    tickets = _load_tickets()
    for ticket in tickets:
        if ticket["id"] == ticket_id:
            old_status = ticket["status"]
            ticket["status"] = new_status
            ticket["updated_at"] = datetime.utcnow().isoformat() + "Z"
            if resolution_note:
                ticket["resolution_note"] = resolution_note
            _save_tickets(tickets)
            return json.dumps({
                "success": True,
                "ticket_id": ticket_id,
                "old_status": old_status,
                "new_status": new_status,
            })
    return json.dumps({"error": f"Ticket {ticket_id} not found"})


@mcp.tool()
def add_comment(
    ticket_id: str,
    comment: str,
    author: str = "soc_agent",
    is_internal: bool = True,
) -> str:
    """
    Add an investigator comment or note to a ticket.

    Args:
        ticket_id: The unique ticket identifier
        comment: The comment text to add
        author: Author name (default: soc_agent)
        is_internal: Whether this is an internal analyst note (default: True)
    """
    tickets = _load_tickets()
    for ticket in tickets:
        if ticket["id"] == ticket_id:
            new_comment = {
                "id": str(uuid.uuid4())[:8],
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "author": author,
                "text": comment,
                "internal": is_internal,
            }
            ticket.setdefault("comments", []).append(new_comment)
            ticket["updated_at"] = datetime.utcnow().isoformat() + "Z"
            _save_tickets(tickets)
            return json.dumps({
                "success": True,
                "ticket_id": ticket_id,
                "comment_id": new_comment["id"],
            })
    return json.dumps({"error": f"Ticket {ticket_id} not found"})


@mcp.tool()
def add_investigation_step(
    ticket_id: str,
    step_title: str,
    finding: str,
    severity_impact: str = "none",
) -> str:
    """
    Record an investigation step and its findings in the ticket.

    Args:
        ticket_id: The unique ticket identifier
        step_title: Brief title of the investigation step
        finding: Detailed finding or result from this step
        severity_impact: Impact on severity assessment (none/increased/decreased)
    """
    tickets = _load_tickets()
    for ticket in tickets:
        if ticket["id"] == ticket_id:
            step = {
                "id": str(uuid.uuid4())[:8],
                "timestamp": datetime.utcnow().isoformat() + "Z",
                "title": step_title,
                "finding": finding,
                "severity_impact": severity_impact,
            }
            ticket.setdefault("investigation_steps", []).append(step)
            ticket["updated_at"] = datetime.utcnow().isoformat() + "Z"
            _save_tickets(tickets)
            return json.dumps({
                "success": True,
                "ticket_id": ticket_id,
                "step_id": step["id"],
            })
    return json.dumps({"error": f"Ticket {ticket_id} not found"})


@mcp.tool()
def add_artifact(
    ticket_id: str,
    artifact_type: str,
    value: str,
    description: str = "",
    malicious: bool = False,
) -> str:
    """
    Add an IOC or artifact to a ticket for tracking.

    Args:
        ticket_id: The unique ticket identifier
        artifact_type: Type of artifact (ip/domain/hash/url/email/hostname/username)
        value: The artifact value
        description: Optional context description
        malicious: Whether this artifact is confirmed malicious
    """
    valid_types = ["ip", "domain", "hash", "url", "email", "hostname", "username"]
    if artifact_type not in valid_types:
        return json.dumps({"error": f"Invalid artifact type. Must be one of: {valid_types}"})

    tickets = _load_tickets()
    for ticket in tickets:
        if ticket["id"] == ticket_id:
            artifact = {
                "id": str(uuid.uuid4())[:8],
                "type": artifact_type,
                "value": value,
                "description": description,
                "malicious": malicious,
                "added_at": datetime.utcnow().isoformat() + "Z",
            }
            ticket.setdefault("artifacts", []).append(artifact)
            ticket["updated_at"] = datetime.utcnow().isoformat() + "Z"
            _save_tickets(tickets)
            return json.dumps({
                "success": True,
                "ticket_id": ticket_id,
                "artifact_id": artifact["id"],
            })
    return json.dumps({"error": f"Ticket {ticket_id} not found"})


@mcp.tool()
def escalate_ticket(
    ticket_id: str,
    escalation_reason: str,
    escalate_to: str = "senior_analyst",
) -> str:
    """
    Escalate a ticket to a higher-tier team or individual.

    Args:
        ticket_id: The unique ticket identifier
        escalation_reason: Why this ticket needs escalation
        escalate_to: Who to escalate to (default: senior_analyst)
    """
    tickets = _load_tickets()
    for ticket in tickets:
        if ticket["id"] == ticket_id:
            ticket["status"] = "in_progress"
            ticket["priority"] = "critical"
            ticket["assignee"] = escalate_to
            ticket["escalated"] = True
            ticket["escalation_reason"] = escalation_reason
            ticket["escalated_at"] = datetime.utcnow().isoformat() + "Z"
            ticket["updated_at"] = datetime.utcnow().isoformat() + "Z"
            _save_tickets(tickets)
            return json.dumps({
                "success": True,
                "ticket_id": ticket_id,
                "escalated_to": escalate_to,
                "new_priority": "critical",
            })
    return json.dumps({"error": f"Ticket {ticket_id} not found"})


@mcp.tool()
def list_tickets(
    status: str = "",
    priority: str = "",
    assignee: str = "",
    limit: int = 20,
) -> str:
    """
    List tickets with optional filters.

    Args:
        status: Filter by status (open/in_progress/pending/closed)
        priority: Filter by priority (critical/high/medium/low)
        assignee: Filter by assignee
        limit: Maximum tickets to return
    """
    tickets = _load_tickets()
    filtered = tickets

    if status:
        filtered = [t for t in filtered if t["status"] == status]
    if priority:
        filtered = [t for t in filtered if t["priority"] == priority]
    if assignee:
        filtered = [t for t in filtered if assignee.lower() in t["assignee"].lower()]

    # Return summary view
    summary = []
    for t in filtered[:limit]:
        summary.append({
            "id": t["id"],
            "title": t["title"],
            "status": t["status"],
            "priority": t["priority"],
            "assignee": t["assignee"],
            "alert_id": t.get("alert_id", ""),
            "created_at": t["created_at"],
            "comment_count": len(t.get("comments", [])),
        })
    return json.dumps({"total": len(filtered), "tickets": summary}, indent=2)


if __name__ == "__main__":
    mcp.run(transport="stdio")
