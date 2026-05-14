"""
Agentic SOC Investigator.
Uses the Claude API with tool use to orchestrate SIEM, ticketing,
and threat intelligence MCP tools for autonomous security investigation.
"""

import json
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import anthropic
from rich.console import Console
from rich.panel import Panel
from rich.syntax import Syntax
from rich.table import Table
from rich import box

from agent.playbooks import Playbook, select_playbook, SYSTEM_PROMPT_BASE
from config import MODEL, ANTHROPIC_API_KEY

console = Console()

# ─── Tool definitions (hand-rolled to avoid needing live MCP processes) ─────────
# In production you'd use the MCP client library to load these from live servers.
# Here we define them directly and route calls to the appropriate server module.

SIEM_TOOLS = [
    {
        "name": "query_alerts",
        "description": "Query SIEM alerts with optional filters for severity, status, source IP, hostname.",
        "input_schema": {
            "type": "object",
            "properties": {
                "severity": {"type": "string", "description": "Filter by severity (critical/high/medium/low/informational)"},
                "status": {"type": "string", "description": "Filter by status (new/investigating/escalated/resolved/false_positive)"},
                "limit": {"type": "integer", "description": "Maximum number of alerts to return"},
                "source_ip": {"type": "string", "description": "Filter by source IP address"},
                "hostname": {"type": "string", "description": "Filter by hostname"},
            },
        },
    },
    {
        "name": "get_alert_details",
        "description": "Retrieve full details for a specific alert by ID.",
        "input_schema": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "string", "description": "The unique alert identifier (e.g., ALERT-2024-001)"},
            },
            "required": ["alert_id"],
        },
    },
    {
        "name": "update_alert_status",
        "description": "Update the investigation status of an alert.",
        "input_schema": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "string"},
                "new_status": {"type": "string", "description": "new/investigating/escalated/resolved/false_positive"},
                "analyst_note": {"type": "string"},
            },
            "required": ["alert_id", "new_status"],
        },
    },
    {
        "name": "search_logs",
        "description": "Search raw SIEM logs using keyword or structured queries.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "start_time": {"type": "string"},
                "end_time": {"type": "string"},
                "source_ip": {"type": "string"},
                "limit": {"type": "integer"},
            },
            "required": ["query"],
        },
    },
    {
        "name": "get_host_timeline",
        "description": "Retrieve a chronological timeline of security events for a specific host.",
        "input_schema": {
            "type": "object",
            "properties": {
                "hostname": {"type": "string"},
                "hours_back": {"type": "integer", "description": "How many hours back to look (default 24)"},
            },
            "required": ["hostname"],
        },
    },
    {
        "name": "get_user_activity",
        "description": "Retrieve recent security-relevant activity for a specific user account.",
        "input_schema": {
            "type": "object",
            "properties": {
                "username": {"type": "string"},
                "hours_back": {"type": "integer"},
            },
            "required": ["username"],
        },
    },
    {
        "name": "get_network_connections",
        "description": "Retrieve network connection history for a given source IP.",
        "input_schema": {
            "type": "object",
            "properties": {
                "source_ip": {"type": "string"},
                "hours_back": {"type": "integer"},
            },
            "required": ["source_ip"],
        },
    },
    {
        "name": "get_siem_statistics",
        "description": "Return overall SIEM dashboard statistics.",
        "input_schema": {"type": "object", "properties": {}},
    },
]

TICKETING_TOOLS = [
    {
        "name": "create_ticket",
        "description": "Create a new incident ticket in the ticketing system.",
        "input_schema": {
            "type": "object",
            "properties": {
                "title": {"type": "string"},
                "description": {"type": "string"},
                "priority": {"type": "string", "description": "critical/high/medium/low"},
                "alert_id": {"type": "string"},
                "assignee": {"type": "string"},
                "labels": {"type": "string", "description": "Comma-separated labels"},
            },
            "required": ["title", "description", "priority"],
        },
    },
    {
        "name": "get_ticket",
        "description": "Retrieve a ticket by its ID.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
            },
            "required": ["ticket_id"],
        },
    },
    {
        "name": "update_ticket_status",
        "description": "Update the status of an existing ticket.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
                "new_status": {"type": "string", "description": "open/in_progress/pending/closed"},
                "resolution_note": {"type": "string"},
            },
            "required": ["ticket_id", "new_status"],
        },
    },
    {
        "name": "add_comment",
        "description": "Add an investigator comment or note to a ticket.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
                "comment": {"type": "string"},
                "author": {"type": "string"},
                "is_internal": {"type": "boolean"},
            },
            "required": ["ticket_id", "comment"],
        },
    },
    {
        "name": "add_investigation_step",
        "description": "Record an investigation step and its findings in the ticket.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
                "step_title": {"type": "string"},
                "finding": {"type": "string"},
                "severity_impact": {"type": "string", "description": "none/increased/decreased"},
            },
            "required": ["ticket_id", "step_title", "finding"],
        },
    },
    {
        "name": "add_artifact",
        "description": "Add an IOC or artifact to a ticket for tracking.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
                "artifact_type": {"type": "string", "description": "ip/domain/hash/url/email/hostname/username"},
                "value": {"type": "string"},
                "description": {"type": "string"},
                "malicious": {"type": "boolean"},
            },
            "required": ["ticket_id", "artifact_type", "value"],
        },
    },
    {
        "name": "escalate_ticket",
        "description": "Escalate a ticket to a higher-tier team or individual.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ticket_id": {"type": "string"},
                "escalation_reason": {"type": "string"},
                "escalate_to": {"type": "string"},
            },
            "required": ["ticket_id", "escalation_reason"],
        },
    },
    {
        "name": "list_tickets",
        "description": "List tickets with optional filters.",
        "input_schema": {
            "type": "object",
            "properties": {
                "status": {"type": "string"},
                "priority": {"type": "string"},
                "assignee": {"type": "string"},
                "limit": {"type": "integer"},
            },
        },
    },
]

THREAT_INTEL_TOOLS = [
    {
        "name": "enrich_ip",
        "description": "Enrich an IP address with threat intelligence data including reputation, threat type, and associated campaigns.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ip_address": {"type": "string"},
            },
            "required": ["ip_address"],
        },
    },
    {
        "name": "enrich_domain",
        "description": "Enrich a domain with threat intelligence and WHOIS data.",
        "input_schema": {
            "type": "object",
            "properties": {
                "domain": {"type": "string"},
            },
            "required": ["domain"],
        },
    },
    {
        "name": "enrich_file_hash",
        "description": "Look up a file hash (MD5/SHA1/SHA256) in threat intelligence feeds.",
        "input_schema": {
            "type": "object",
            "properties": {
                "file_hash": {"type": "string"},
            },
            "required": ["file_hash"],
        },
    },
    {
        "name": "get_mitre_technique",
        "description": "Get MITRE ATT&CK technique details, detections, and mitigations.",
        "input_schema": {
            "type": "object",
            "properties": {
                "technique_id": {"type": "string", "description": "e.g., T1059.001"},
            },
            "required": ["technique_id"],
        },
    },
    {
        "name": "check_ip_reputation",
        "description": "Quick reputation check for an IP address. Returns risk score and category.",
        "input_schema": {
            "type": "object",
            "properties": {
                "ip_address": {"type": "string"},
            },
            "required": ["ip_address"],
        },
    },
    {
        "name": "search_ioc_feeds",
        "description": "Search across multiple threat intelligence feeds for an IOC (IP, domain, hash, URL, email).",
        "input_schema": {
            "type": "object",
            "properties": {
                "ioc_value": {"type": "string"},
                "ioc_type": {"type": "string", "description": "auto/ip/domain/hash/url/email"},
            },
            "required": ["ioc_value"],
        },
    },
    {
        "name": "get_threat_campaign_info",
        "description": "Get information about a known threat actor campaign or malware family.",
        "input_schema": {
            "type": "object",
            "properties": {
                "campaign_name": {"type": "string"},
            },
            "required": ["campaign_name"],
        },
    },
]

ALL_TOOLS = SIEM_TOOLS + TICKETING_TOOLS + THREAT_INTEL_TOOLS


def _dispatch_tool(tool_name: str, tool_input: dict) -> str:
    """Route a tool call to the appropriate MCP server module."""
    # Import server modules and call the appropriate function
    siem_tool_names = {t["name"] for t in SIEM_TOOLS}
    ticketing_tool_names = {t["name"] for t in TICKETING_TOOLS}
    threat_intel_tool_names = {t["name"] for t in THREAT_INTEL_TOOLS}

    try:
        if tool_name in siem_tool_names:
            from mcp_servers import siem_server
            fn = getattr(siem_server, tool_name)
        elif tool_name in ticketing_tool_names:
            from mcp_servers import ticketing_server
            fn = getattr(ticketing_server, tool_name)
        elif tool_name in threat_intel_tool_names:
            from mcp_servers import threat_intel_server
            fn = getattr(threat_intel_server, tool_name)
        else:
            return json.dumps({"error": f"Unknown tool: {tool_name}"})

        result = fn(**tool_input)
        return result
    except Exception as e:
        return json.dumps({"error": f"Tool execution failed: {str(e)}"})


class SOCAgent:
    """
    Autonomous SOC analyst agent powered by Claude.
    Orchestrates SIEM, ticketing, and threat intel tools
    to investigate security alerts using structured playbooks.
    """

    def __init__(self, api_key: str = ANTHROPIC_API_KEY, model: str = MODEL):
        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = model
        self.tool_call_count = 0
        self.investigation_log: list[dict] = []

    def investigate_alert(
        self,
        alert_id: str,
        playbook: Playbook | None = None,
        max_iterations: int = 30,
    ) -> str:
        """
        Run a full playbook-guided investigation for a given alert.
        Returns the final investigation summary.
        """
        # Fetch alert details to select playbook
        from mcp_servers.siem_server import get_alert_details
        alert_raw = get_alert_details(alert_id)
        alert = json.loads(alert_raw)

        if "error" in alert:
            return f"Error: {alert['error']}"

        if playbook is None:
            playbook = select_playbook(
                alert.get("title", ""),
                alert.get("description", ""),
                alert.get("mitre_technique", ""),
            )

        self._print_investigation_header(alert, playbook)

        system_prompt = playbook.full_system_prompt()
        user_message = playbook.investigation_prompt(alert_id, alert["title"])

        messages = [{"role": "user", "content": user_message}]
        self.tool_call_count = 0
        self.investigation_log = []

        final_response = ""
        iteration = 0

        with console.status("[bold green]Agent investigating...", spinner="dots"):
            while iteration < max_iterations:
                iteration += 1

                response = self.client.messages.create(
                    model=self.model,
                    max_tokens=16000,
                    system=system_prompt,
                    tools=ALL_TOOLS,
                    messages=messages,
                    thinking={"type": "adaptive"},
                )

                # Collect text from this response turn
                turn_text = ""
                tool_use_blocks = []

                for block in response.content:
                    if block.type == "text":
                        turn_text += block.text
                    elif block.type == "tool_use":
                        tool_use_blocks.append(block)

                if turn_text:
                    final_response = turn_text

                # Append assistant response to messages
                messages.append({"role": "assistant", "content": response.content})

                if response.stop_reason == "end_turn":
                    break

                if response.stop_reason == "tool_use" and tool_use_blocks:
                    tool_results = []
                    for tool_block in tool_use_blocks:
                        self.tool_call_count += 1
                        tool_name = tool_block.name
                        tool_input = tool_block.input

                        self._log_tool_call(tool_name, tool_input)
                        result = _dispatch_tool(tool_name, tool_input)
                        self._log_tool_result(tool_name, result)

                        tool_results.append({
                            "type": "tool_result",
                            "tool_use_id": tool_block.id,
                            "content": result,
                        })

                    messages.append({"role": "user", "content": tool_results})
                else:
                    break

        self._print_investigation_summary(alert, final_response)
        return final_response

    def run_dashboard(self) -> None:
        """Display a SOC dashboard with current alert statistics."""
        from mcp_servers.siem_server import get_siem_statistics, query_alerts
        from mcp_servers.ticketing_server import list_tickets

        stats = json.loads(get_siem_statistics())
        open_alerts = json.loads(query_alerts(status="new", limit=10))
        tickets = json.loads(list_tickets(status="open", limit=10))

        console.print(Panel.fit(
            "[bold cyan]🔒 SOC Dashboard[/bold cyan]",
            border_style="cyan"
        ))

        # Stats table
        stats_table = Table(title="Alert Statistics", box=box.ROUNDED)
        stats_table.add_column("Metric", style="cyan")
        stats_table.add_column("Value", style="white")

        stats_table.add_row("Total Alerts", str(stats["total_alerts"]))
        stats_table.add_row("Open Critical", f"[red]{stats['open_critical']}[/red]")
        stats_table.add_row("Alert Rate/Hour", str(stats["alert_rate_per_hour"]))
        for sev, count in stats.get("by_severity", {}).items():
            color = {"critical": "red", "high": "orange1", "medium": "yellow", "low": "green"}.get(sev, "white")
            stats_table.add_row(f"  {sev.title()}", f"[{color}]{count}[/{color}]")
        console.print(stats_table)
        console.print()

        # Open alerts table
        if open_alerts:
            alert_table = Table(title="New Alerts Requiring Investigation", box=box.ROUNDED)
            alert_table.add_column("ID", style="cyan", no_wrap=True)
            alert_table.add_column("Title", style="white")
            alert_table.add_column("Severity", style="white")
            alert_table.add_column("Source IP", style="dim")
            alert_table.add_column("Hostname", style="dim")

            for alert in open_alerts:
                sev_color = {"critical": "red", "high": "orange1", "medium": "yellow", "low": "green"}.get(
                    alert["severity"], "white"
                )
                alert_table.add_row(
                    alert["id"],
                    alert["title"][:50] + ("..." if len(alert["title"]) > 50 else ""),
                    f"[{sev_color}]{alert['severity'].upper()}[/{sev_color}]",
                    alert.get("source_ip", ""),
                    alert.get("hostname", ""),
                )
            console.print(alert_table)
            console.print()

        # Open tickets
        if tickets.get("tickets"):
            ticket_table = Table(title="Open Tickets", box=box.ROUNDED)
            ticket_table.add_column("Ticket ID", style="cyan")
            ticket_table.add_column("Title", style="white")
            ticket_table.add_column("Priority", style="white")
            ticket_table.add_column("Alert", style="dim")

            for ticket in tickets["tickets"]:
                pri_color = {"critical": "red", "high": "orange1", "medium": "yellow", "low": "green"}.get(
                    ticket["priority"], "white"
                )
                ticket_table.add_row(
                    ticket["id"],
                    ticket["title"][:50] + ("..." if len(ticket["title"]) > 50 else ""),
                    f"[{pri_color}]{ticket['priority'].upper()}[/{pri_color}]",
                    ticket.get("alert_id", "—"),
                )
            console.print(ticket_table)

    def chat(self, message: str, conversation_history: list | None = None) -> tuple[str, list]:
        """
        Free-form SOC analyst chat mode.
        Returns (response_text, updated_conversation_history).
        """
        if conversation_history is None:
            conversation_history = []

        conversation_history.append({"role": "user", "content": message})

        messages = list(conversation_history)
        final_response = ""

        while True:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=8192,
                system=SYSTEM_PROMPT_BASE,
                tools=ALL_TOOLS,
                messages=messages,
                thinking={"type": "adaptive"},
            )

            tool_use_blocks = []
            for block in response.content:
                if block.type == "text":
                    final_response = block.text
                elif block.type == "tool_use":
                    tool_use_blocks.append(block)

            messages.append({"role": "assistant", "content": response.content})

            if response.stop_reason == "end_turn":
                break

            if response.stop_reason == "tool_use" and tool_use_blocks:
                tool_results = []
                for tool_block in tool_use_blocks:
                    result = _dispatch_tool(tool_block.name, tool_block.input)
                    tool_results.append({
                        "type": "tool_result",
                        "tool_use_id": tool_block.id,
                        "content": result,
                    })
                messages.append({"role": "user", "content": tool_results})
            else:
                break

        conversation_history.append({"role": "assistant", "content": final_response})
        return final_response, conversation_history

    # ─── Private display helpers ─────────────────────────────────────────────

    def _print_investigation_header(self, alert: dict, playbook: Playbook) -> None:
        sev_color = {"critical": "red", "high": "orange1", "medium": "yellow", "low": "green"}.get(
            alert.get("severity", ""), "white"
        )
        console.print(Panel(
            f"[bold]Alert:[/bold] {alert.get('id', 'Unknown')}\n"
            f"[bold]Title:[/bold] {alert.get('title', 'Unknown')}\n"
            f"[bold]Severity:[/bold] [{sev_color}]{alert.get('severity', '').upper()}[/{sev_color}]\n"
            f"[bold]Playbook:[/bold] [cyan]{playbook.name}[/cyan]\n"
            f"[bold]MITRE:[/bold] {alert.get('mitre_technique', 'N/A')} | "
            f"[bold]Tactic:[/bold] {alert.get('mitre_tactic', 'N/A')}",
            title="[bold cyan]🔍 SOC Investigation Starting[/bold cyan]",
            border_style="cyan",
        ))
        console.print()

    def _log_tool_call(self, tool_name: str, tool_input: dict) -> None:
        self.investigation_log.append({"type": "tool_call", "tool": tool_name, "input": tool_input})
        color_map = {
            # SIEM tools
            "query_alerts": "blue", "get_alert_details": "blue", "search_logs": "blue",
            "get_host_timeline": "blue", "get_user_activity": "blue", "get_network_connections": "blue",
            "update_alert_status": "blue",
            # Ticketing tools
            "create_ticket": "green", "add_comment": "green", "add_investigation_step": "green",
            "add_artifact": "green", "escalate_ticket": "red", "update_ticket_status": "green",
            "get_ticket": "green",
            # Threat intel
            "enrich_ip": "magenta", "enrich_domain": "magenta", "enrich_file_hash": "magenta",
            "get_mitre_technique": "magenta", "check_ip_reputation": "magenta",
            "search_ioc_feeds": "magenta", "get_threat_campaign_info": "magenta",
        }
        color = color_map.get(tool_name, "white")
        icon_map = {
            "create_ticket": "🎫", "escalate_ticket": "🚨", "enrich_ip": "🌐",
            "enrich_domain": "🌐", "get_host_timeline": "📅", "add_artifact": "📌",
        }
        icon = icon_map.get(tool_name, "🔧")
        short_input = {k: str(v)[:40] for k, v in tool_input.items()}
        console.print(f"  [{color}]{icon} [{self.tool_call_count:02d}] {tool_name}[/{color}] "
                      f"[dim]{short_input}[/dim]")

    def _log_tool_result(self, tool_name: str, result: str) -> None:
        self.investigation_log.append({"type": "tool_result", "tool": tool_name, "result": result})
        try:
            data = json.loads(result)
            if "error" in data:
                console.print(f"     [red]⚠ Error: {data['error']}[/red]")
            elif "success" in data and data["success"]:
                console.print(f"     [green]✓ Success[/green]")
        except Exception:
            pass

    def _print_investigation_summary(self, alert: dict, final_response: str) -> None:
        console.print()
        console.print(Panel(
            f"[bold]Alert:[/bold] {alert.get('id')}\n"
            f"[bold]Tool calls made:[/bold] {self.tool_call_count}\n"
            f"[bold]Investigation steps logged:[/bold] "
            f"{sum(1 for e in self.investigation_log if e['type'] == 'tool_call' and 'add_investigation_step' in e['tool'])}",
            title="[bold green]✅ Investigation Complete[/bold green]",
            border_style="green",
        ))
        console.print()
        console.print(Panel(
            final_response,
            title="[bold]Analyst Report[/bold]",
            border_style="white",
        ))
