import logging
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from core.utils import (
    inventory_identifiers,
    is_scannable,
    now,
    parse_datetime,
    parse_scan,
    remediation_days,
)

TEMPLATE_PATH = Path(__file__).resolve().parent.parent / "docs" / "templates" / "monthly-report-template.md"


def analyze_inventory_components(ssp_file: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Extract inventory items from the SSP with what is needed to match them to a scan"""
    items = ssp_file["system-security-plan"].get("system-implementation", {}).get("inventory-items", [])

    return [
        {
            "uuid": item.get("uuid", ""),
            "description": item.get("description", ""),
            "identifiers": inventory_identifiers(item),
            "scannable": is_scannable(item),
            "authorized_ports": {
                prop.get("value") for prop in item.get("props", []) if prop.get("name") == "port"
            },
        }
        for item in items
    ]


def analyze_scan_findings(scan_file: str) -> Dict[str, Any]:
    """Summarize a Nessus scan file. Raises if the file cannot be read."""
    scan = parse_scan(scan_file)
    severity_counts = defaultdict(int)
    kev_findings = []

    for host in scan["hosts"]:
        findings = [f for f in host["findings"] if f["severity"] > 0]
        host["finding_count"] = len(findings)
        # Port 0 is used for host-level findings, not an open port
        host["ports"] = {f["port"] for f in host["findings"] if f["port"] and f["port"] != "0"}
        host["services"] = {f["service"] for f in host["findings"] if f["service"]}

        for finding in findings:
            severity_counts[finding["severity"]] += 1
        for finding in host["findings"]:
            if finding["kev"] or "CISA KEV" in finding["name"]:
                kev_findings.append({
                    "host": host["name"], "finding": finding["name"], "added": finding["kev"],
                })

    return {
        "hosts": scan["hosts"],
        "severity_counts": severity_counts,
        "kev_findings": kev_findings,
    }


def calculate_metrics(inventory: List[Dict[str, Any]], scan_findings: Dict[str, Any]) -> Dict[str, Any]:
    """Compare the inventory with the scan"""
    hosts = scan_findings["hosts"]
    scannable = [item for item in inventory if item["scannable"]]

    found, missing, port_discrepancies = [], [], []
    matched_hosts = set()

    for item in inventory:
        item_hosts = [host for host in hosts if item["identifiers"] & host["identifiers"]]
        matched_hosts.update(host["name"] for host in item_hosts)

        if item_hosts:
            found.append(item)
        elif item["scannable"]:
            missing.append(item)

        # Only checked for items that list their authorized ports
        if item["authorized_ports"]:
            for host in item_hosts:
                unauthorized_ports = host["ports"] - item["authorized_ports"]
                if unauthorized_ports:
                    port_discrepancies.append({
                        "host": host["name"],
                        "unauthorized_ports": sorted(unauthorized_ports, key=_port_number),
                    })

    # Items found in the scan count as scannable, whatever the inventory says
    total = len({item["uuid"] for item in scannable} | {item["uuid"] for item in found})

    return {
        "coverage": {
            "percentage": (len(found) / total * 100) if total else 0,
            "total_components": total,
            "scanned_components": len(found),
            "scanned_hosts": len(hosts),
        },
        "missing": missing,
        "not_scannable": [item for item in inventory if not item["scannable"] and item not in found],
        "unauthorized": [host["name"] for host in hosts if host["name"] not in matched_hosts],
        "port_discrepancies": port_discrepancies,
        "severity_counts": scan_findings["severity_counts"],
    }


def _port_number(port: str) -> int:
    return int(port) if port.isdigit() else 0


def calculate_risk_score(metrics: Dict[str, Any]) -> Tuple[str, str]:
    """Calculate overall risk score based on multiple factors"""
    concerns = []

    if metrics['coverage']['percentage'] < 90:
        concerns.append("Low scan coverage")

    if len(metrics['unauthorized']) > 0:
        concerns.append("Unauthorized components detected")

    if metrics['severity_counts'][4] > 0 or metrics['severity_counts'][3] > 0:
        concerns.append("Critical or High findings present")

    if len(metrics['port_discrepancies']) > 3:
        concerns.append("Multiple port discrepancies")

    if len(concerns) == 0:
        return "Satisfactory", "No major concerns identified"
    elif len(concerns) <= 2:
        return "Minor Concern", f"Issues: {', '.join(concerns)}"
    else:
        return "Major Concern", f"Multiple issues: {', '.join(concerns)}"


def _risk_level(risk: Dict[str, Any]) -> Optional[str]:
    """Risk level of an OSCAL risk, taken from its impact"""
    for characterization in risk.get("characterizations", []):
        for facet in characterization.get("facets", []):
            if facet.get("name") == "impact":
                return facet.get("value")
    return None


def analyze_poams(poam_file: Dict[str, Any], today: Optional[datetime] = None) -> Dict[str, Any]:
    """
    Work out which POA&M items are open and which are late.

    A POA&M item has no status or dates of its own; they come from the risks
    and observations it links to. The detection date is the earliest
    ``collected`` date of its observations. The deadline is the deadline on
    its risk, or else the detection date plus the days allowed for the risk
    level. Items whose risks are all closed are left out.
    """
    today = today or now()
    poam = poam_file["plan-of-action-and-milestones"]
    risks = {risk.get("uuid"): risk for risk in poam.get("risks", [])}
    observations = {obs.get("uuid"): obs for obs in poam.get("observations", [])}

    result = {"open_items": [], "late_items": [], "deviation_items": []}

    for item in poam.get("poam-items", []):
        observation_ids = {ref.get("observation-uuid") for ref in item.get("related-observations", [])}

        item_risks = [
            risks[ref.get("risk-uuid")]
            for ref in item.get("related-risks", [])
            if ref.get("risk-uuid") in risks
        ]
        if not item_risks:
            # The risk link does not resolve; use risks that share an observation
            item_risks = [
                risk for risk in risks.values()
                if observation_ids & {ref.get("observation-uuid") for ref in risk.get("related-observations", [])}
            ]

        open_risks = [risk for risk in item_risks if risk.get("status") != "closed"]
        if item_risks and not open_risks:
            continue

        for risk in open_risks:
            observation_ids |= {ref.get("observation-uuid") for ref in risk.get("related-observations", [])}
        collected = [
            parse_datetime(observations[obs_id]["collected"])
            for obs_id in observation_ids
            if obs_id in observations and observations[obs_id].get("collected")
        ]
        detected = min(collected) if collected else None

        deadlines = [parse_datetime(risk["deadline"]) for risk in open_risks if risk.get("deadline")]
        deadline = min(deadlines) if deadlines else None
        if deadline is None and detected is not None:
            days = [remediation_days(_risk_level(risk)) for risk in open_risks]
            days = [d for d in days if d is not None]
            if days:
                deadline = detected + timedelta(days=min(days))

        entry = {
            "title": item.get("title", ""),
            "detected": detected,
            "age_days": (today - detected).days if detected else None,
            "deadline": deadline,
        }
        result["open_items"].append(entry)

        # A risk with an approved deviation is still open, but is not counted as late
        if open_risks and all(risk.get("status") == "deviation-approved" for risk in open_risks):
            result["deviation_items"].append(entry)
        elif deadline is not None and deadline < today:
            result["late_items"].append({**entry, "days_late": (today - deadline).days})

    return result


def _age_text(entry: Dict[str, Any]) -> str:
    if entry["age_days"] is None:
        return "detection date unknown"
    return f"open {entry['age_days']} days, detected {entry['detected'].date().isoformat()}"


def _bullets(lines: List[str], empty: str) -> str:
    return "\n".join(f"- {line}" for line in lines) or empty


def generate_monthly_report(ssp_file: Dict[str, Any], scan_file_path: str, poam_file: Dict[str, Any]) -> None:
    """Generate monthly security report"""
    try:
        if not TEMPLATE_PATH.exists():
            raise FileNotFoundError(f"Report template not found: {TEMPLATE_PATH}")

        template_content = TEMPLATE_PATH.read_text()

        # Get system information
        ssp = ssp_file["system-security-plan"]
        characteristics = ssp.get("system-characteristics", {})
        system_name = ssp.get("metadata", {}).get("title", "Unknown System")
        system_ids = characteristics.get("system-ids") or [{}]
        system_id = system_ids[0].get("id", "Unknown ID")
        system_desc = characteristics.get("description", "No description available")

        # Analyze current state
        inventory = analyze_inventory_components(ssp_file)
        scan_findings = analyze_scan_findings(scan_file_path)
        metrics = calculate_metrics(inventory, scan_findings)
        poam_metrics = analyze_poams(poam_file)

        risk_score, risk_reason = calculate_risk_score(metrics)

        hosts = scan_findings["hosts"]
        by_findings = sorted(hosts, key=lambda host: host["finding_count"], reverse=True)
        by_age = sorted(
            poam_metrics["open_items"],
            key=lambda entry: entry["age_days"] if entry["age_days"] is not None else -1,
            reverse=True,
        )

        replacements = {
            "[System Name]": system_name,
            "[System ID]": system_id,
            "[System-Description]": system_desc,
            "[Risk-Score]": f"{risk_score} - {risk_reason}",

            "[Coverage Percentage]": f"{metrics['coverage']['percentage']:.1f}",
            "[Total Components]": str(metrics['coverage']['total_components']),
            "[Scanned Components]": str(metrics['coverage']['scanned_components']),
            "[Scanned Hosts]": str(metrics['coverage']['scanned_hosts']),

            "[Missing-Components]": _bullets(
                [f"{item['description']} ({item['uuid']})" for item in metrics['missing']], "None"),
            "[Not-Scannable]": _bullets(
                [f"{item['description']} ({item['uuid']})" for item in metrics['not_scannable']], "None"),
            "[Unauthorized-Components]": _bullets(metrics['unauthorized'], "None"),
            "[Port-Discrepancies]": _bullets(
                [f"{item['host']}: {', '.join(item['unauthorized_ports'])}"
                 for item in metrics['port_discrepancies']], "None"),

            "[Vulnerable-Components]": _bullets(
                [f"{host['name']}: {host['finding_count']} findings"
                 for host in by_findings[:5] if host["finding_count"]], "None"),
            "[Service-Distribution]": _bullets(
                [f"{host['name']}: {', '.join(sorted(host['services']))}"
                 for host in hosts if host["services"]], "None"),
            "[Port-Exposure]": _bullets(
                [f"{host['name']}: {len(host['ports'])} open ports" for host in hosts], "None"),

            "[Critical-Count]": str(metrics['severity_counts'][4]),
            "[High-Count]": str(metrics['severity_counts'][3]),
            "[Medium-Count]": str(metrics['severity_counts'][2]),
            "[Low-Count]": str(metrics['severity_counts'][1]),

            "[KEV-Findings]": _bullets(
                [f"{item['finding']} on {item['host']}"
                 + (f" (added to KEV {item['added']})" if item['added'] else "")
                 for item in scan_findings['kev_findings']],
                "None found"),

            "[Open-POAMs]": str(len(poam_metrics["open_items"])),
            "[Late-POAMs]": str(len(poam_metrics["late_items"])),
            "[Deviation-POAMs]": str(len(poam_metrics["deviation_items"])),

            "[Late-POAMs-List]": _bullets(
                [f"{item['title']} ({item['days_late']} days late, "
                 f"deadline {item['deadline'].date().isoformat()}, {_age_text(item)})"
                 for item in poam_metrics["late_items"]], "No late POA&Ms"),
            "[Open-POAMs-List]": _bullets(
                [f"{item['title']} ({_age_text(item)})" for item in by_age], "No open POA&Ms"),
            "[Deviation-POAMs-List]": _bullets(
                [f"{item['title']} ({_age_text(item)})" for item in poam_metrics["deviation_items"]],
                "None"),

            "[Date]": datetime.now().strftime("%B %d, %Y"),
        }

        # Fill the template in one pass, so text from the input files is never treated as a placeholder
        parts = template_content.split("[")
        report_content = parts[0]
        for part in parts[1:]:
            name, closed, rest = part.partition("]")
            placeholder = f"[{name}]"
            if closed and placeholder in replacements:
                report_content += replacements[placeholder] + rest
            else:
                report_content += "[" + part

        # Save report
        output_path = Path("reports") / f"monthly_report_{datetime.now().strftime('%Y%m')}.md"
        output_path.parent.mkdir(exist_ok=True)
        output_path.write_text(report_content)

        print(f"Monthly report generated: {output_path}")

    except Exception as e:
        logging.error(f"Error generating monthly report: {str(e)}")
        raise
