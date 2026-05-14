"""
Alert enrichment pipeline.
Pre-processes alerts before the main investigation to extract IOCs
and queue them for threat intelligence lookup.
"""

import json
import re
from dataclasses import dataclass, field
from typing import Literal

# Regex patterns for extracting IOCs from raw alert text
IP_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
    r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\b"
)
DOMAIN_PATTERN = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)"
    r"+(?:com|net|org|ru|cn|de|nl|io|co|uk|gov|edu|mil)\b"
)
HASH_PATTERN = re.compile(r"\b[0-9a-fA-F]{32,64}\b")
URL_PATTERN = re.compile(r"https?://[^\s\"'<>]+")

IOCType = Literal["ip", "domain", "hash", "url", "email"]


@dataclass
class ExtractedIOC:
    value: str
    ioc_type: IOCType
    source_field: str
    context: str = ""


@dataclass
class AlertEnrichment:
    alert_id: str
    iocs: list[ExtractedIOC] = field(default_factory=list)
    internal_ips: list[str] = field(default_factory=list)
    external_ips: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    hashes: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    risk_score: int = 0
    enrichment_notes: list[str] = field(default_factory=list)

    def summary(self) -> dict:
        return {
            "alert_id": self.alert_id,
            "total_iocs": len(self.iocs),
            "external_ips": self.external_ips,
            "internal_ips": self.internal_ips,
            "domains": self.domains,
            "hashes": self.hashes,
            "urls": self.urls,
            "initial_risk_score": self.risk_score,
            "notes": self.enrichment_notes,
        }


def _is_internal_ip(ip: str) -> bool:
    """Check if IP is in private/RFC1918 space."""
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    first, second = int(parts[0]), int(parts[1])
    return (
        first == 10
        or (first == 172 and 16 <= second <= 31)
        or (first == 192 and second == 168)
        or (first == 127)
    )


def extract_iocs_from_alert(alert: dict) -> AlertEnrichment:
    """
    Extract all IOCs from a SIEM alert's fields.
    Returns an AlertEnrichment object with classified IOCs.
    """
    enrichment = AlertEnrichment(alert_id=alert.get("id", ""))
    seen = set()

    # Fields to scan for IOCs
    scan_fields = ["description", "raw_log", "title"]

    # Always include explicit alert fields
    for field_name in ["source_ip", "dest_ip"]:
        ip = alert.get(field_name, "")
        if ip and ip not in seen:
            seen.add(ip)
            ioc = ExtractedIOC(value=ip, ioc_type="ip", source_field=field_name)
            enrichment.iocs.append(ioc)
            if _is_internal_ip(ip):
                enrichment.internal_ips.append(ip)
            else:
                enrichment.external_ips.append(ip)

    # Scan text fields for additional IOCs
    for field_name in scan_fields:
        text = alert.get(field_name, "")
        if not text:
            continue

        # Extract IPs
        for ip in IP_PATTERN.findall(text):
            if ip not in seen:
                seen.add(ip)
                ioc = ExtractedIOC(value=ip, ioc_type="ip", source_field=field_name)
                enrichment.iocs.append(ioc)
                if _is_internal_ip(ip):
                    enrichment.internal_ips.append(ip)
                else:
                    enrichment.external_ips.append(ip)

        # Extract domains
        for domain in DOMAIN_PATTERN.findall(text):
            if domain not in seen and not _is_internal_ip(domain):
                seen.add(domain)
                enrichment.iocs.append(
                    ExtractedIOC(value=domain, ioc_type="domain", source_field=field_name)
                )
                enrichment.domains.append(domain)

        # Extract hashes
        for hash_val in HASH_PATTERN.findall(text):
            if hash_val not in seen and len(hash_val) in (32, 40, 64):
                seen.add(hash_val)
                enrichment.iocs.append(
                    ExtractedIOC(value=hash_val, ioc_type="hash", source_field=field_name)
                )
                enrichment.hashes.append(hash_val)

        # Extract URLs
        for url in URL_PATTERN.findall(text):
            if url not in seen:
                seen.add(url)
                enrichment.iocs.append(
                    ExtractedIOC(value=url, ioc_type="url", source_field=field_name)
                )
                enrichment.urls.append(url)

    # Calculate initial risk score based on alert properties
    sev_scores = {"critical": 90, "high": 70, "medium": 40, "low": 20, "informational": 5}
    enrichment.risk_score = sev_scores.get(alert.get("severity", "").lower(), 30)

    # Increase risk if external IPs present
    if enrichment.external_ips:
        enrichment.enrichment_notes.append(
            f"Found {len(enrichment.external_ips)} external IP(s) requiring threat intel enrichment"
        )

    if enrichment.domains:
        enrichment.enrichment_notes.append(
            f"Found {len(enrichment.domains)} domain(s) requiring reputation check"
        )

    if enrichment.hashes:
        enrichment.enrichment_notes.append(
            f"Found {len(enrichment.hashes)} file hash(es) for malware analysis"
        )

    tactic = alert.get("mitre_tactic", "").lower()
    if tactic in ("exfiltration", "lateral movement", "impact"):
        enrichment.risk_score = min(100, enrichment.risk_score + 20)
        enrichment.enrichment_notes.append(
            f"High-risk MITRE tactic '{tactic}' — elevated priority"
        )

    return enrichment


def prioritize_alerts(alerts: list[dict]) -> list[dict]:
    """
    Sort alerts by investigation priority.
    Critical active threats are surfaced first.
    """
    def priority_score(alert: dict) -> int:
        enrichment = extract_iocs_from_alert(alert)
        score = enrichment.risk_score

        # Boost for certain MITRE tactics
        high_priority_tactics = {"exfiltration", "lateral movement", "impact", "initial access"}
        if alert.get("mitre_tactic", "").lower() in high_priority_tactics:
            score += 15

        # Boost for unresolved alerts
        if alert.get("status") == "new":
            score += 10

        return score

    return sorted(alerts, key=priority_score, reverse=True)
