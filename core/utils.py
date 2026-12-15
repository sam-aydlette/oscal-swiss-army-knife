"""Shared rules used by every command.

The rules live here so that all commands agree on them:

* Severity comes from the first of these a finding has: the scanner's own
  ``severity`` rating, then CVSS v3, then CVSS v2, then anything else (the
  plugin's ``risk_factor``). When the others disagree with the one used, they
  are shown beside it.
* Remediation deadlines are counted from the detection date.
* A scanned host matches an inventory item when they share any identifier.
"""
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

# Nessus ReportItem severity attribute
SEVERITY_LABELS = {0: "Info", 1: "Low", 2: "Medium", 3: "High", 4: "Critical"}

# POA&M risk level for each scanner severity
RISK_LEVELS = {4: "critical", 3: "high", 2: "moderate", 1: "low"}

# Days allowed for remediation, counted from the detection date
REMEDIATION_DAYS = {"critical": 15, "high": 30, "moderate": 90, "low": 180}

# Inventory properties that identify a host on the network
NETWORK_ID_PROPS = {
    "ipv4-address", "ipv6-address", "fqdn", "uri", "hostname",
    "netbios-name", "mac-address",
}
# Inventory properties compared with scanned hosts
MATCH_PROPS = NETWORK_ID_PROPS | {"asset-id"}

# Host properties in a scan compared with the inventory
SCAN_ID_TAGS = {"host-ip", "host-fqdn", "netbios-name", "hostname", "mac-address"}


def severity_label(severity: int) -> str:
    """Name of a scanner severity number"""
    return SEVERITY_LABELS.get(severity, f"Unknown ({severity})")


def risk_level(severity: int) -> str:
    """POA&M risk level for a scanner severity number"""
    return RISK_LEVELS.get(severity, "low")


def remediation_days(level: str) -> Optional[int]:
    """Days allowed to remediate a risk level, or None if the level is unknown"""
    level = (level or "").lower()
    if level == "medium":
        level = "moderate"
    return REMEDIATION_DAYS.get(level)


def _score(value: Optional[str]) -> Optional[float]:
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def cvss3_severity(score: float) -> int:
    """Severity number for a CVSS v3 base score"""
    if score >= 9.0:
        return 4
    if score >= 7.0:
        return 3
    if score >= 4.0:
        return 2
    return 1 if score > 0 else 0


def cvss2_severity(score: float) -> int:
    """Severity number for a CVSS v2 base score (Tenable's ranges: 10.0 is Critical)"""
    if score >= 10.0:
        return 4
    if score >= 7.0:
        return 3
    if score >= 4.0:
        return 2
    return 1 if score > 0 else 0


def severity_ratings(scanner: Optional[str], cvss3: Optional[str], cvss2: Optional[str],
                     risk_factor: Optional[str]) -> List[Dict[str, Any]]:
    """
    Every rating a finding carries, in order of precedence:
    scanner rating, then CVSS v3, then CVSS v2, then anything else.
    The first entry is the severity the tool uses.
    """
    ratings = []

    if scanner is not None and scanner.strip().isdigit() and int(scanner) in SEVERITY_LABELS:
        ratings.append({"source": "scanner", "severity": int(scanner)})

    score = _score(cvss3)
    if score is not None:
        ratings.append({"source": f"CVSS v3 {cvss3.strip()}", "severity": cvss3_severity(score)})

    score = _score(cvss2)
    if score is not None:
        ratings.append({"source": f"CVSS v2 {cvss2.strip()}", "severity": cvss2_severity(score)})

    names = {"none": 0, "info": 0, "low": 1, "medium": 2, "moderate": 2, "high": 3, "critical": 4}
    text = (risk_factor or "").strip().lower()
    if text in names:
        ratings.append({"source": "risk factor", "severity": names[text]})

    return ratings


def describe_severity(finding: Dict[str, Any]) -> str:
    """
    The severity in use and where it came from, plus the finding's other
    ratings when any of them disagrees with it.
    """
    label = severity_label(finding["severity"])
    ratings = finding.get("ratings") or []
    if not ratings:
        return label

    used, others = ratings[0], ratings[1:]
    disagree = any(other["severity"] != used["severity"] for other in others)
    if used["source"] == "scanner" and not disagree:
        return label

    parts = [used["source"]]
    if disagree:
        parts.append(", ".join(f"{o['source']} {severity_label(o['severity'])}" for o in others))
    return f"{label} ({'; '.join(parts)})"


def parse_datetime(value: str) -> datetime:
    """Parse an OSCAL date-time; a value with no timezone is taken as UTC"""
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def now() -> datetime:
    return datetime.now(timezone.utc)


def _scan_datetime(value: Optional[str]) -> Optional[datetime]:
    """Parse a Nessus host time such as 'Mon Jul  1 11:40:48 2013'"""
    if not value:
        return None
    try:
        parsed = datetime.strptime(" ".join(value.split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return parsed.replace(tzinfo=timezone.utc)


def parse_scan(scan_file: str) -> Dict[str, Any]:
    """
    Read a Nessus v2 scan file.

    Returns a dict with ``targets`` (configured scan targets) and ``hosts``.
    Each host has name, ip, os, identifiers, scanned (date or None) and
    findings. Raises if the file cannot be read or parsed.
    """
    root = ET.parse(scan_file).getroot()

    targets: List[str] = []
    target = root.find('.//preference[name="TARGET"]/value')
    if target is not None and target.text:
        targets = [name.strip() for name in target.text.split(",") if name.strip()]

    hosts = []
    for report_host in root.findall(".//ReportHost"):
        name = report_host.get("name") or ""
        tags = {
            tag.get("name"): (tag.text or "")
            for tag in report_host.findall("HostProperties/tag")
        }

        identifiers = {name.lower()} if name else set()
        for tag_name in SCAN_ID_TAGS:
            for value in tags.get(tag_name, "").split():
                identifiers.add(value.lower())

        findings = []
        for item in report_host.findall("ReportItem"):
            ratings = severity_ratings(
                item.get("severity"),
                item.findtext("cvss3_base_score"),
                item.findtext("cvss_base_score"),
                item.findtext("risk_factor"),
            )
            findings.append({
                "host": name,
                "severity": ratings[0]["severity"] if ratings else 0,
                "ratings": ratings,
                "plugin_id": item.get("pluginID"),
                "name": item.get("pluginName", ""),
                "port": item.get("port", ""),
                "protocol": item.get("protocol", ""),
                "service": item.get("svc_name", ""),
                "description": item.findtext("description") or "",
                "solution": item.findtext("solution") or "",
                # Date the CVE was added to the CISA Known Exploited Vulnerabilities catalog
                "kev": (item.findtext("cisa-known-exploited") or "").strip(),
            })

        hosts.append({
            "name": name,
            "ip": tags.get("host-ip", ""),
            "os": tags.get("operating-system", ""),
            "identifiers": identifiers,
            "scanned": _scan_datetime(tags.get("HOST_END")) or _scan_datetime(tags.get("HOST_START")),
            "findings": findings,
        })

    return {"targets": targets, "hosts": hosts}


def inventory_identifiers(item: Dict[str, Any]) -> Set[str]:
    """Every value of an SSP inventory item that could name it in a scan"""
    identifiers = set()
    if item.get("uuid"):
        identifiers.add(item["uuid"].lower())

    for prop in item.get("props", []):
        value = (prop.get("value") or "").strip().lower()
        if not value or prop.get("name") not in MATCH_PROPS:
            continue
        identifiers.add(value)
        if prop.get("name") == "uri":
            host = urlparse(value if "://" in value else f"//{value}").hostname
            if host:
                identifiers.add(host)

    return identifiers


def is_scannable(item: Dict[str, Any]) -> bool:
    """
    Whether an inventory item is expected to appear in a scan.

    An item is not scannable when it says so (is-scanned = no), or when it is
    a software entry with nothing that identifies it on the network.
    """
    props = {prop.get("name"): (prop.get("value") or "") for prop in item.get("props", [])}
    if props.get("is-scanned", "").lower() in ("no", "false"):
        return False
    if "software-name" in props and not NETWORK_ID_PROPS & set(props):
        return False
    return True
