import os
from dotenv import load_dotenv

load_dotenv()

ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
MODEL = "claude-opus-4-7"

SIEM_SERVER_HOST = "localhost"
SIEM_SERVER_PORT = 8001
TICKETING_SERVER_PORT = 8002
THREAT_INTEL_SERVER_PORT = 8003

SEVERITY_LEVELS = ["critical", "high", "medium", "low", "informational"]
ALERT_STATUSES = ["new", "investigating", "escalated", "resolved", "false_positive"]
TICKET_STATUSES = ["open", "in_progress", "pending", "closed"]
