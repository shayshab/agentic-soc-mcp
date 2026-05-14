"""
Threat Intelligence MCP Server — simulates VirusTotal/MISP/OTX enrichment.
Provides IOC enrichment, reputation checks, and threat context.
"""

import json
import random
from datetime import datetime, timedelta

try:
    from mcp.server.fastmcp import FastMCP
    _MCP_AVAILABLE = True
except ImportError:
    _MCP_AVAILABLE = False
    class FastMCP:  # type: ignore
        def __init__(self, name: str): pass
        def tool(self): return lambda fn: fn
        def run(self, **_): pass

mcp = FastMCP("Threat Intel Server")

# Simulated threat intel database
MALICIOUS_IPS = {
    "185.220.101.47": {
        "reputation": "malicious",
        "threat_type": "C2 Server",
        "campaigns": ["BlackCat Ransomware", "Cobalt Strike"],
        "country": "DE",
        "asn": "AS205100",
        "first_seen": "2023-06-01",
        "last_seen": "2024-01-14",
        "confidence": 95,
    },
    "185.220.101.12": {
        "reputation": "malicious",
        "threat_type": "Malware Distribution",
        "campaigns": ["Emotet", "IcedID"],
        "country": "NL",
        "asn": "AS205100",
        "first_seen": "2023-09-12",
        "last_seen": "2024-01-13",
        "confidence": 92,
    },
    "203.0.113.88": {
        "reputation": "suspicious",
        "threat_type": "Scanning/Brute Force",
        "campaigns": ["Mirai Botnet"],
        "country": "CN",
        "asn": "AS4837",
        "first_seen": "2023-11-05",
        "last_seen": "2024-01-15",
        "confidence": 78,
    },
}

MALICIOUS_DOMAINS = {
    "evil-domain.com": {
        "reputation": "malicious",
        "category": "DNS Tunneling / C2",
        "registrar": "Namecheap",
        "created": "2023-12-01",
        "malware_families": ["DNScat", "Cobalt Strike"],
        "confidence": 98,
    },
    "evil-phish.net": {
        "reputation": "malicious",
        "category": "Phishing",
        "registrar": "GoDaddy",
        "created": "2024-01-10",
        "malware_families": ["Credential Harvester"],
        "confidence": 97,
    },
    "suspicious-domain.ru": {
        "reputation": "suspicious",
        "category": "Suspicious Hosting",
        "registrar": "RU-CENTER",
        "created": "2023-08-15",
        "malware_families": [],
        "confidence": 65,
    },
}

MALICIOUS_HASHES = {
    "a3f8b2c1d4e5f6789012345678901234": {
        "reputation": "malicious",
        "file_type": "PE32 executable",
        "size_bytes": 458752,
        "malware_family": "Cobalt Strike Beacon",
        "detections": "58/72",
        "first_seen": "2023-10-15",
        "last_seen": "2024-01-12",
        "confidence": 99,
    },
}

MITRE_TECHNIQUES = {
    "T1059.001": {
        "name": "PowerShell",
        "tactic": "Execution",
        "description": "Adversaries may abuse PowerShell commands and scripts for execution.",
        "detections": ["Monitor PowerShell execution", "Block encoded commands", "Script block logging"],
        "mitigations": ["M1038: Execution Prevention", "M1042: Disable or Remove Feature or Program"],
    },
    "T1110.001": {
        "name": "Password Guessing",
        "tactic": "Credential Access",
        "description": "Adversaries with no prior knowledge of credentials may guess passwords.",
        "detections": ["Monitor failed authentication events", "Detect brute force patterns"],
        "mitigations": ["M1036: Account Use Policies", "M1032: Multi-factor Authentication"],
    },
    "T1048.003": {
        "name": "Exfiltration Over Alternative Protocol: DNS",
        "tactic": "Exfiltration",
        "description": "Adversaries may steal data by exfiltrating it over an unencrypted DNS channel.",
        "detections": ["Monitor DNS query volume", "Detect unusually long subdomains"],
        "mitigations": ["M1031: Network Intrusion Prevention", "M1037: Filter Network Traffic"],
    },
    "T1566.001": {
        "name": "Spearphishing Attachment",
        "tactic": "Initial Access",
        "description": "Adversaries may send spearphishing emails with a malicious attachment.",
        "detections": ["Monitor for suspicious email attachments", "Sandbox detonation"],
        "mitigations": ["M1049: Antivirus/Antimalware", "M1031: Network Intrusion Prevention"],
    },
    "T1021.006": {
        "name": "Windows Remote Management",
        "tactic": "Lateral Movement",
        "description": "Adversaries may use Windows Remote Management to interact with systems.",
        "detections": ["Monitor WMI execution", "Track remote service interactions"],
        "mitigations": ["M1042: Disable or Remove Feature or Program", "M1030: Network Segmentation"],
    },
}


@mcp.tool()
def enrich_ip(ip_address: str) -> str:
    """
    Enrich an IP address with threat intelligence data.

    Args:
        ip_address: The IP address to look up (e.g., 185.220.101.47)
    """
    if ip_address in MALICIOUS_IPS:
        data = MALICIOUS_IPS[ip_address].copy()
        data["ip"] = ip_address
        data["enriched_at"] = datetime.utcnow().isoformat() + "Z"
        data["sources"] = ["VirusTotal", "AbuseIPDB", "Shodan", "AlienVault OTX"]
        return json.dumps(data, indent=2)

    # Return clean result for unknown IPs
    return json.dumps({
        "ip": ip_address,
        "reputation": "unknown",
        "confidence": 0,
        "country": _random_country(),
        "asn": f"AS{random.randint(1000, 65000)}",
        "sources": ["VirusTotal", "AbuseIPDB"],
        "enriched_at": datetime.utcnow().isoformat() + "Z",
        "note": "No threat intelligence found for this IP",
    }, indent=2)


@mcp.tool()
def enrich_domain(domain: str) -> str:
    """
    Enrich a domain with threat intelligence and WHOIS data.

    Args:
        domain: The domain name to look up (e.g., evil-domain.com)
    """
    if domain in MALICIOUS_DOMAINS:
        data = MALICIOUS_DOMAINS[domain].copy()
        data["domain"] = domain
        data["enriched_at"] = datetime.utcnow().isoformat() + "Z"
        data["sources"] = ["VirusTotal", "URLhaus", "AlienVault OTX", "Cisco Talos"]
        data["passive_dns"] = [
            {"ip": f"185.220.{random.randint(1,254)}.{random.randint(1,254)}", "first_seen": "2024-01-01"},
        ]
        return json.dumps(data, indent=2)

    return json.dumps({
        "domain": domain,
        "reputation": "unknown",
        "confidence": 0,
        "sources": ["VirusTotal", "URLhaus"],
        "enriched_at": datetime.utcnow().isoformat() + "Z",
        "note": "No threat intelligence found for this domain",
    }, indent=2)


@mcp.tool()
def enrich_file_hash(file_hash: str) -> str:
    """
    Look up a file hash (MD5/SHA1/SHA256) in threat intelligence feeds.

    Args:
        file_hash: The file hash to look up
    """
    if file_hash in MALICIOUS_HASHES:
        data = MALICIOUS_HASHES[file_hash].copy()
        data["hash"] = file_hash
        data["enriched_at"] = datetime.utcnow().isoformat() + "Z"
        data["sources"] = ["VirusTotal", "MalwareBazaar", "Hybrid Analysis"]
        return json.dumps(data, indent=2)

    return json.dumps({
        "hash": file_hash,
        "reputation": "unknown",
        "detections": "0/72",
        "sources": ["VirusTotal", "MalwareBazaar"],
        "enriched_at": datetime.utcnow().isoformat() + "Z",
        "note": "Hash not found in threat intelligence databases",
    }, indent=2)


@mcp.tool()
def get_mitre_technique(technique_id: str) -> str:
    """
    Get MITRE ATT&CK technique details, detections, and mitigations.

    Args:
        technique_id: The MITRE ATT&CK technique ID (e.g., T1059.001)
    """
    if technique_id in MITRE_TECHNIQUES:
        data = MITRE_TECHNIQUES[technique_id].copy()
        data["technique_id"] = technique_id
        data["url"] = f"https://attack.mitre.org/techniques/{technique_id.replace('.', '/')}/"
        return json.dumps(data, indent=2)

    return json.dumps({
        "error": f"Technique {technique_id} not found in MITRE ATT&CK database",
        "suggestion": "Check https://attack.mitre.org for valid technique IDs",
    })


@mcp.tool()
def check_ip_reputation(ip_address: str) -> str:
    """
    Quick reputation check for an IP address. Returns risk score and category.

    Args:
        ip_address: The IP address to check
    """
    if ip_address in MALICIOUS_IPS:
        info = MALICIOUS_IPS[ip_address]
        return json.dumps({
            "ip": ip_address,
            "risk_score": info["confidence"],
            "category": info["threat_type"],
            "verdict": "MALICIOUS",
            "block_recommended": True,
        })

    risk_score = random.randint(0, 30)
    return json.dumps({
        "ip": ip_address,
        "risk_score": risk_score,
        "category": "Unknown",
        "verdict": "CLEAN" if risk_score < 20 else "SUSPICIOUS",
        "block_recommended": risk_score >= 70,
    })


@mcp.tool()
def search_ioc_feeds(ioc_value: str, ioc_type: str = "auto") -> str:
    """
    Search across multiple threat intelligence feeds for an IOC.

    Args:
        ioc_value: The IOC to search for (IP, domain, hash, URL, email)
        ioc_type: Type of IOC — auto-detected if not specified (ip/domain/hash/url/email)
    """
    results = {
        "ioc": ioc_value,
        "type": ioc_type,
        "feeds_checked": ["VirusTotal", "AbuseIPDB", "AlienVault OTX", "Shodan", "URLhaus",
                          "MalwareBazaar", "Cisco Talos", "IBM X-Force"],
        "hits": [],
        "searched_at": datetime.utcnow().isoformat() + "Z",
    }

    # Check if it's a known malicious indicator
    if ioc_value in MALICIOUS_IPS:
        results["hits"].append({
            "feed": "AlienVault OTX",
            "verdict": "malicious",
            "context": MALICIOUS_IPS[ioc_value]["threat_type"],
        })
        results["hits"].append({
            "feed": "AbuseIPDB",
            "verdict": "malicious",
            "confidence": MALICIOUS_IPS[ioc_value]["confidence"],
        })
        results["verdict"] = "MALICIOUS"
        results["confidence"] = MALICIOUS_IPS[ioc_value]["confidence"]
    elif ioc_value in MALICIOUS_DOMAINS:
        results["hits"].append({
            "feed": "VirusTotal",
            "verdict": "malicious",
            "context": MALICIOUS_DOMAINS[ioc_value]["category"],
        })
        results["verdict"] = "MALICIOUS"
        results["confidence"] = MALICIOUS_DOMAINS[ioc_value]["confidence"]
    elif ioc_value in MALICIOUS_HASHES:
        results["hits"].append({
            "feed": "MalwareBazaar",
            "verdict": "malicious",
            "context": MALICIOUS_HASHES[ioc_value]["malware_family"],
        })
        results["verdict"] = "MALICIOUS"
        results["confidence"] = MALICIOUS_HASHES[ioc_value]["confidence"]
    else:
        results["verdict"] = "NOT_FOUND"
        results["confidence"] = 0
        results["note"] = "No matching records across threat intelligence feeds"

    return json.dumps(results, indent=2)


@mcp.tool()
def get_threat_campaign_info(campaign_name: str) -> str:
    """
    Get information about a known threat actor campaign or malware family.

    Args:
        campaign_name: Name of the campaign or malware family
    """
    campaigns = {
        "BlackCat Ransomware": {
            "type": "Ransomware",
            "first_seen": "2021-11",
            "targets": "Healthcare, Manufacturing, Financial",
            "ttps": ["T1059.001", "T1021.006", "T1048.003"],
            "iocs": {
                "ips": ["185.220.101.47", "185.220.101.48"],
                "domains": ["blackcat-leak.site"],
            },
            "description": "BlackCat (ALPHV) is a ransomware-as-a-service group known for triple extortion.",
            "mitigation": "Deploy EDR, implement MFA, segment networks, maintain offline backups",
        },
        "Cobalt Strike": {
            "type": "Post-Exploitation Framework",
            "first_seen": "2012",
            "targets": "All sectors",
            "ttps": ["T1059.001", "T1055", "T1021.006"],
            "description": "Cobalt Strike is a commercial adversary simulation tool widely abused by threat actors.",
            "mitigation": "Block beacon traffic, monitor for suspicious PowerShell, implement EDR",
        },
        "Emotet": {
            "type": "Banking Trojan / Loader",
            "first_seen": "2014",
            "targets": "Financial, Healthcare, Government",
            "ttps": ["T1566.001", "T1059.001", "T1547.001"],
            "description": "Emotet is a modular banking trojan that delivers secondary payloads.",
            "mitigation": "Email filtering, disable Office macros, user awareness training",
        },
    }

    for name, info in campaigns.items():
        if campaign_name.lower() in name.lower():
            info["campaign"] = name
            return json.dumps(info, indent=2)

    return json.dumps({
        "campaign": campaign_name,
        "note": "Campaign not found in local database. Check external threat intelligence platforms.",
        "suggested_resources": ["MITRE ATT&CK", "Mandiant", "CrowdStrike", "AlienVault OTX"],
    })


def _random_country() -> str:
    return random.choice(["US", "GB", "DE", "FR", "NL", "JP", "CA", "AU", "SG"])


if __name__ == "__main__":
    mcp.run(transport="stdio")
