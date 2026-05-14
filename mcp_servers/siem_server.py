"""
SIEM MCP Server — simulates Splunk/Elastic SIEM integration.
Exposes tools for querying alerts, logs, and timelines.
"""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path

try:
    from mcp.server.fastmcp import FastMCP
    _MCP_AVAILABLE = True
except ImportError:
    _MCP_AVAILABLE = False
    # Stub so the module works without the mcp package installed
    class FastMCP:  # type: ignore
        def __init__(self, name: str): pass
        def tool(self): return lambda fn: fn
        def run(self, **_): pass

DATA_DIR = Path(__file__).parent.parent / "data"

mcp = FastMCP("SIEM Server")

# Load mock alert data at startup
def _load_alerts() -> list[dict]:
    with open(DATA_DIR / "mock_alerts.json") as f:
        return json.load(f)

def _save_alerts(alerts: list[dict]) -> None:
    with open(DATA_DIR / "mock_alerts.json", "w") as f:
        json.dump(alerts, f, indent=2)


@mcp.tool()
def query_alerts(
    severity: str = "",
    status: str = "",
    limit: int = 10,
    source_ip: str = "",
    hostname: str = "",
) -> str:
    """
    Query SIEM alerts with optional filters.

    Args:
        severity: Filter by severity (critical/high/medium/low/informational)
        status: Filter by status (new/investigating/escalated/resolved/false_positive)
        limit: Maximum number of alerts to return (default 10)
        source_ip: Filter by source IP address
        hostname: Filter by hostname
    """
    alerts = _load_alerts()
    filtered = alerts

    if severity:
        filtered = [a for a in filtered if a["severity"].lower() == severity.lower()]
    if status:
        filtered = [a for a in filtered if a["status"].lower() == status.lower()]
    if source_ip:
        filtered = [a for a in filtered if a["source_ip"] == source_ip]
    if hostname:
        filtered = [a for a in filtered if hostname.lower() in a["hostname"].lower()]

    return json.dumps(filtered[:limit], indent=2)


@mcp.tool()
def get_alert_details(alert_id: str) -> str:
    """
    Retrieve full details for a specific alert by ID.

    Args:
        alert_id: The unique alert identifier (e.g., ALERT-2024-001)
    """
    alerts = _load_alerts()
    for alert in alerts:
        if alert["id"] == alert_id:
            return json.dumps(alert, indent=2)
    return json.dumps({"error": f"Alert {alert_id} not found"})


@mcp.tool()
def update_alert_status(alert_id: str, new_status: str, analyst_note: str = "") -> str:
    """
    Update the investigation status of an alert.

    Args:
        alert_id: The unique alert identifier
        new_status: New status (new/investigating/escalated/resolved/false_positive)
        analyst_note: Optional note from the analyst
    """
    valid_statuses = ["new", "investigating", "escalated", "resolved", "false_positive"]
    if new_status not in valid_statuses:
        return json.dumps({"error": f"Invalid status. Must be one of: {valid_statuses}"})

    alerts = _load_alerts()
    for alert in alerts:
        if alert["id"] == alert_id:
            old_status = alert["status"]
            alert["status"] = new_status
            alert["last_updated"] = datetime.utcnow().isoformat() + "Z"
            if analyst_note:
                alert.setdefault("analyst_notes", []).append({
                    "timestamp": datetime.utcnow().isoformat() + "Z",
                    "note": analyst_note,
                })
            _save_alerts(alerts)
            return json.dumps({
                "success": True,
                "alert_id": alert_id,
                "old_status": old_status,
                "new_status": new_status,
            })
    return json.dumps({"error": f"Alert {alert_id} not found"})


@mcp.tool()
def search_logs(
    query: str,
    start_time: str = "",
    end_time: str = "",
    source_ip: str = "",
    limit: int = 20,
) -> str:
    """
    Search raw SIEM logs using keyword or structured queries.

    Args:
        query: Search query string (keyword or field:value syntax)
        start_time: ISO 8601 start time filter
        end_time: ISO 8601 end time filter
        source_ip: Filter logs by source IP
        limit: Maximum log entries to return
    """
    # Simulate log search results based on query
    mock_logs = _generate_mock_logs(query, source_ip, limit)
    return json.dumps({
        "query": query,
        "total_results": len(mock_logs),
        "logs": mock_logs,
        "search_time_ms": random.randint(120, 850),
    }, indent=2)


@mcp.tool()
def get_host_timeline(hostname: str, hours_back: int = 24) -> str:
    """
    Retrieve a chronological timeline of security events for a specific host.

    Args:
        hostname: The hostname or IP to get timeline for
        hours_back: How many hours back to look (default 24)
    """
    events = _generate_host_timeline(hostname, hours_back)
    return json.dumps({
        "hostname": hostname,
        "period_hours": hours_back,
        "event_count": len(events),
        "timeline": events,
    }, indent=2)


@mcp.tool()
def get_user_activity(username: str, hours_back: int = 48) -> str:
    """
    Retrieve recent security-relevant activity for a specific user account.

    Args:
        username: The username to investigate
        hours_back: How many hours back to look (default 48)
    """
    activity = _generate_user_activity(username, hours_back)
    return json.dumps({
        "username": username,
        "period_hours": hours_back,
        "risk_score": random.randint(40, 95),
        "activity": activity,
    }, indent=2)


@mcp.tool()
def get_network_connections(source_ip: str, hours_back: int = 6) -> str:
    """
    Retrieve network connection history for a given source IP.

    Args:
        source_ip: The source IP to investigate
        hours_back: How many hours back to look (default 6)
    """
    connections = _generate_network_connections(source_ip, hours_back)
    return json.dumps({
        "source_ip": source_ip,
        "period_hours": hours_back,
        "unique_destinations": len(set(c["dest_ip"] for c in connections)),
        "connections": connections,
    }, indent=2)


@mcp.tool()
def get_siem_statistics() -> str:
    """Return overall SIEM dashboard statistics."""
    alerts = _load_alerts()
    stats = {
        "total_alerts": len(alerts),
        "by_severity": {},
        "by_status": {},
        "open_critical": 0,
    }
    for alert in alerts:
        sev = alert["severity"]
        stats["by_severity"][sev] = stats["by_severity"].get(sev, 0) + 1
        sta = alert["status"]
        stats["by_status"][sta] = stats["by_status"].get(sta, 0) + 1
        if sev == "critical" and sta == "new":
            stats["open_critical"] += 1

    stats["alert_rate_per_hour"] = round(len(alerts) / 24, 2)
    return json.dumps(stats, indent=2)


# --- Mock data generators ---

def _generate_mock_logs(query: str, source_ip: str, limit: int) -> list[dict]:
    base_time = datetime.utcnow()
    logs = []
    event_types = [
        "process_creation", "network_connection", "file_creation",
        "registry_modification", "authentication", "dns_query",
    ]
    for i in range(min(limit, 15)):
        ts = base_time - timedelta(minutes=random.randint(1, 360))
        logs.append({
            "timestamp": ts.isoformat() + "Z",
            "event_type": random.choice(event_types),
            "source_ip": source_ip or f"192.168.{random.randint(1,10)}.{random.randint(1,254)}",
            "hostname": f"HOST-{random.randint(1, 50):03d}",
            "message": f"[{query}] Event matched — process: cmd.exe parent: explorer.exe",
            "raw": f"EventID={random.randint(4000, 5000)} query={query}",
        })
    return sorted(logs, key=lambda x: x["timestamp"], reverse=True)


def _generate_host_timeline(hostname: str, hours_back: int) -> list[dict]:
    base_time = datetime.utcnow()
    events = []
    event_templates = [
        ("process_creation", "powershell.exe -enc {cmd}", "high"),
        ("network_connection", "Outbound TCP to 185.220.101.47:443", "critical"),
        ("authentication", "Local logon: SYSTEM", "low"),
        ("file_creation", "C:\\Windows\\Temp\\update.exe written to disk", "high"),
        ("registry_modification", "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run modified", "medium"),
        ("wmi_execution", "WMI remote execution spawned cmd.exe", "critical"),
        ("dns_query", "Query for suspicious-domain.ru resolved", "high"),
        ("process_injection", "Hollowing detected in svchost.exe", "critical"),
    ]
    for i in range(random.randint(8, 20)):
        ts = base_time - timedelta(minutes=random.randint(1, hours_back * 60))
        ev_type, desc, sev = random.choice(event_templates)
        events.append({
            "timestamp": ts.isoformat() + "Z",
            "event_type": ev_type,
            "severity": sev,
            "hostname": hostname,
            "description": desc.format(cmd="JABjAG0AZA=="),
            "process": f"PID-{random.randint(1000, 9999)}",
        })
    return sorted(events, key=lambda x: x["timestamp"])


def _generate_user_activity(username: str, hours_back: int) -> list[dict]:
    base_time = datetime.utcnow()
    activities = []
    templates = [
        ("login_success", f"Successful logon for {username}", "low"),
        ("login_failure", f"Failed logon for {username} from new IP", "medium"),
        ("file_access", "Accessed sensitive HR database", "high"),
        ("email_sent", "Sent email with large attachment externally", "medium"),
        ("privilege_escalation", "Ran process as Administrator", "high"),
        ("vpn_login", "VPN connection from unusual geolocation", "high"),
        ("data_download", "Downloaded 2.3 GB from SharePoint", "critical"),
    ]
    for i in range(random.randint(5, 12)):
        ts = base_time - timedelta(minutes=random.randint(10, hours_back * 60))
        ev_type, desc, sev = random.choice(templates)
        activities.append({
            "timestamp": ts.isoformat() + "Z",
            "activity_type": ev_type,
            "severity": sev,
            "description": desc,
            "source_ip": f"192.168.{random.randint(1,5)}.{random.randint(1,254)}",
        })
    return sorted(activities, key=lambda x: x["timestamp"])


def _generate_network_connections(source_ip: str, hours_back: int) -> list[dict]:
    base_time = datetime.utcnow()
    connections = []
    dest_ips = [
        "185.220.101.47", "10.0.0.1", "8.8.8.8",
        "185.220.101.12", "192.168.1.1", "203.0.113.5",
    ]
    for i in range(random.randint(10, 30)):
        ts = base_time - timedelta(minutes=random.randint(1, hours_back * 60))
        dest = random.choice(dest_ips)
        connections.append({
            "timestamp": ts.isoformat() + "Z",
            "source_ip": source_ip,
            "dest_ip": dest,
            "dest_port": random.choice([80, 443, 22, 445, 3389, 8080]),
            "protocol": random.choice(["TCP", "UDP"]),
            "bytes_sent": random.randint(1024, 1024 * 1024),
            "bytes_recv": random.randint(512, 512 * 1024),
            "duration_sec": random.randint(1, 300),
            "suspicious": dest in ["185.220.101.47", "185.220.101.12"],
        })
    return sorted(connections, key=lambda x: x["timestamp"])


if __name__ == "__main__":
    mcp.run(transport="stdio")
