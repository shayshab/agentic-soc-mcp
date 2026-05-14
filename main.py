#!/usr/bin/env python3
"""
Agentic SOC with MCP — Main Entry Point

Modes:
  dashboard   — Show SOC overview with current alerts and tickets
  investigate — Run full playbook investigation on a specific alert
  triage      — Auto-triage all new alerts by priority
  chat        — Free-form SOC analyst chat mode
  demo        — End-to-end demonstration of all capabilities
"""

import json
import sys
import os
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Prompt, Confirm
from rich import print as rprint

console = Console()


def check_api_key() -> str:
    api_key = os.getenv("ANTHROPIC_API_KEY", "")
    if not api_key:
        console.print(Panel(
            "[red]ANTHROPIC_API_KEY environment variable not set.[/red]\n\n"
            "Set it with:\n"
            "  [bold]export ANTHROPIC_API_KEY=your-api-key-here[/bold]\n\n"
            "Or create a [bold].env[/bold] file with:\n"
            "  [bold]ANTHROPIC_API_KEY=your-api-key-here[/bold]",
            title="⚠️ Missing API Key",
            border_style="red",
        ))
        sys.exit(1)
    return api_key


def show_banner():
    console.print(Panel(
        "[bold cyan]Agentic SOC with MCP[/bold cyan]\n\n"
        "[white]A Claude-powered Security Operations prototype connecting:\n"
        "  • [blue]SIEM[/blue] — Alert querying, log search, host timelines\n"
        "  • [green]Ticketing[/green] — Incident creation, escalation, artifact tracking\n"
        "  • [magenta]Threat Intel[/magenta] — IP/domain/hash enrichment, MITRE ATT&CK\n\n"
        "Automated playbooks for: Phishing, Malware, Lateral Movement,\n"
        "Brute Force, and Data Exfiltration incidents[/white]",
        border_style="cyan",
        title="🔒 SOC Platform",
    ))
    console.print()


def run_dashboard():
    from agent.soc_agent import SOCAgent
    agent = SOCAgent()
    agent.run_dashboard()


def run_investigation(alert_id: str | None = None):
    from agent.soc_agent import SOCAgent
    from mcp_servers.siem_server import query_alerts

    if not alert_id:
        # Show available alerts and let user pick
        alerts_raw = query_alerts(status="new", limit=10)
        alerts = json.loads(alerts_raw)

        if not alerts:
            console.print("[yellow]No new alerts to investigate.[/yellow]")
            return

        console.print("[bold]Available alerts for investigation:[/bold]")
        for i, alert in enumerate(alerts):
            sev = alert["severity"]
            sev_color = {"critical": "red", "high": "orange1", "medium": "yellow", "low": "green"}.get(sev, "white")
            console.print(
                f"  [{i+1}] [{sev_color}]{alert['id']}[/{sev_color}] — "
                f"{alert['title'][:60]} ({sev.upper()})"
            )

        console.print()
        choice = Prompt.ask("Select alert number (or enter alert ID directly)")

        try:
            idx = int(choice) - 1
            if 0 <= idx < len(alerts):
                alert_id = alerts[idx]["id"]
            else:
                alert_id = choice
        except ValueError:
            alert_id = choice

    agent = SOCAgent()
    agent.investigate_alert(alert_id)


def run_triage():
    """Auto-triage all new alerts by priority order."""
    from agent.soc_agent import SOCAgent
    from agent.enrichment import prioritize_alerts
    from mcp_servers.siem_server import query_alerts

    alerts_raw = query_alerts(status="new", limit=20)
    alerts = json.loads(alerts_raw)

    if not alerts:
        console.print("[yellow]No new alerts requiring triage.[/yellow]")
        return

    prioritized = prioritize_alerts(alerts)

    console.print(Panel(
        f"Found [bold]{len(prioritized)}[/bold] new alerts — investigating in priority order",
        title="🎯 Auto-Triage Mode",
        border_style="yellow",
    ))

    agent = SOCAgent()

    for i, alert in enumerate(prioritized[:3], 1):  # Investigate top 3
        console.print(f"\n[bold cyan]━━ Investigating {i}/{min(3, len(prioritized))}: "
                      f"{alert['id']} ━━[/bold cyan]")
        agent.investigate_alert(alert["id"])

        if i < min(3, len(prioritized)):
            if not Confirm.ask("\nContinue to next alert?", default=True):
                break


def run_chat():
    """Interactive free-form SOC analyst chat."""
    from agent.soc_agent import SOCAgent

    agent = SOCAgent()
    history = []

    console.print(Panel(
        "You are now connected to your AI SOC analyst.\n"
        "Ask anything about alerts, investigations, threat intel, or run queries.\n"
        "Type [bold]'exit'[/bold] or [bold]'quit'[/bold] to leave.",
        title="💬 SOC Analyst Chat",
        border_style="green",
    ))

    while True:
        console.print()
        user_input = Prompt.ask("[bold green]You[/bold green]")

        if user_input.lower() in ("exit", "quit", "q"):
            console.print("[dim]Ending chat session.[/dim]")
            break

        with console.status("[bold green]Analyst thinking...", spinner="dots"):
            response, history = agent.chat(user_input, history)

        console.print(f"\n[bold cyan]SOC Analyst[/bold cyan]: {response}")


def run_demo():
    """Full end-to-end demonstration of the SOC platform."""
    from agent.soc_agent import SOCAgent

    console.print(Panel(
        "Running a full demonstration:\n"
        "1. Show dashboard\n"
        "2. Investigate a phishing alert (ALERT-2024-004)\n"
        "3. Investigate a lateral movement alert (ALERT-2024-005)\n"
        "4. Quick chat query",
        title="🎬 Demo Mode",
        border_style="magenta",
    ))

    agent = SOCAgent()

    # Step 1: Dashboard
    console.print("\n[bold magenta]━━━ STEP 1: SOC Dashboard ━━━[/bold magenta]\n")
    agent.run_dashboard()

    if not Confirm.ask("\nContinue to phishing investigation?", default=True):
        return

    # Step 2: Phishing investigation
    console.print("\n[bold magenta]━━━ STEP 2: Phishing Investigation ━━━[/bold magenta]\n")
    agent.investigate_alert("ALERT-2024-004")

    if not Confirm.ask("\nContinue to lateral movement investigation?", default=True):
        return

    # Step 3: Lateral movement (critical)
    console.print("\n[bold magenta]━━━ STEP 3: Lateral Movement Investigation ━━━[/bold magenta]\n")
    agent.investigate_alert("ALERT-2024-005")

    if not Confirm.ask("\nContinue to chat demo?", default=True):
        return

    # Step 4: Quick chat
    console.print("\n[bold magenta]━━━ STEP 4: Chat Query ━━━[/bold magenta]\n")
    console.print("[bold green]You[/bold green]: What is the current status of our open critical alerts? "
                  "Provide a brief threat summary.")

    with console.status("[bold green]Analyst thinking...", spinner="dots"):
        response, _ = agent.chat(
            "What is the current status of our open critical alerts? Provide a brief threat summary.",
        )
    console.print(f"\n[bold cyan]SOC Analyst[/bold cyan]: {response}")
    console.print("\n[bold green]Demo complete![/bold green]")


def main():
    show_banner()
    check_api_key()

    if len(sys.argv) < 2:
        mode = Prompt.ask(
            "Select mode",
            choices=["dashboard", "investigate", "triage", "chat", "demo"],
            default="demo",
        )
    else:
        mode = sys.argv[1].lower()

    console.print()

    if mode == "dashboard":
        run_dashboard()
    elif mode == "investigate":
        alert_id = sys.argv[2] if len(sys.argv) > 2 else None
        run_investigation(alert_id)
    elif mode == "triage":
        run_triage()
    elif mode == "chat":
        run_chat()
    elif mode == "demo":
        run_demo()
    else:
        console.print(f"[red]Unknown mode: {mode}[/red]")
        console.print("Valid modes: dashboard, investigate, triage, chat, demo")
        sys.exit(1)


if __name__ == "__main__":
    main()
