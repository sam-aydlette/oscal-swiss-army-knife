from datetime import datetime, timedelta
import xml.etree.ElementTree as ET
from typing import Dict, Any, List, Set, Tuple
from pathlib import Path
import logging
from collections import defaultdict
import statistics

def analyze_inventory_components(ssp_file: Dict[str, Any]) -> Dict[str, Any]:
    """Extract and analyze component information from SSP"""
    inventory = {
        "components": {},
        "total_count": 0,
        "authorized_ports": defaultdict(set)
    }
    
    try:
        items = ssp_file["system-security-plan"]["system-implementation"].get("inventory-items", [])
        
        for item in items:
            component_id = item.get("uuid", "")
            description = item.get("description", "")
            
            # Get component properties
            props = item.get("props", [])
            ports = set()
            services = set()
            
            for prop in props:
                if prop.get("name") == "port":
                    ports.add(prop.get("value"))
                elif prop.get("name") == "service":
                    services.add(prop.get("value"))
            
            inventory["components"][component_id] = {
                "description": description,
                "authorized_ports": ports,
                "services": services
            }
            
            inventory["authorized_ports"][component_id] = ports
            
        inventory["total_count"] = len(inventory["components"])
        
    except Exception as e:
        logging.error(f"Error analyzing inventory: {str(e)}")
        
    return inventory

def analyze_scan_findings(scan_file: str) -> Dict[str, Any]:
    """Analyze findings from Nessus scan file"""
    findings = {
        "severity_counts": defaultdict(int),
        "components": defaultdict(list),
        "ports": defaultdict(set),
        "services": defaultdict(set),
        "kev_findings": [],
        "scanned_hosts": set()
    }
    
    try:
        tree = ET.parse(scan_file)
        root = tree.getroot()
        
        for host in root.findall(".//ReportHost"):
            hostname = host.get("name")
            findings["scanned_hosts"].add(hostname)
            
            for item in host.findall("ReportItem"):
                severity = int(item.get("severity", "0"))
                plugin_name = item.get("pluginName", "")
                port = item.get("port", "")
                svc_name = item.get("svc_name", "")
                
                # Track findings
                if severity > 0:
                    findings["severity_counts"][severity] += 1
                    findings["components"][hostname].append({
                        "severity": severity,
                        "name": plugin_name
                    })
                
                # Track ports and services
                if port:
                    findings["ports"][hostname].add(port)
                if svc_name:
                    findings["services"][hostname].add(svc_name)
                
                # Check for KEV findings
                if "CISA KEV" in plugin_name:
                    findings["kev_findings"].append({
                        "host": hostname,
                        "finding": plugin_name
                    })
                    
    except Exception as e:
        logging.error(f"Error analyzing scan file: {str(e)}")
        
    return findings

def calculate_metrics(inventory: Dict[str, Any], scan_findings: Dict[str, Any]) -> Dict[str, Any]:
    """Calculate combined metrics from inventory and scan data"""
    metrics = {
        "coverage": {},
        "missing": [],
        "unauthorized": [],
        "port_discrepancies": [],
        "risk_density": {},
        "service_distribution": {},
        "port_exposure": {},
        "severity_counts": scan_findings["severity_counts"]
    }
    
    # Calculate coverage
    total_inventory = inventory["total_count"]
    scanned_count = len(scan_findings["scanned_hosts"])
    metrics["coverage"] = {
        "percentage": (scanned_count / total_inventory * 100) if total_inventory > 0 else 0,
        "total_components": total_inventory,
        "scanned_components": scanned_count
    }
    
    # Find missing and unauthorized components
    inventory_ids = set(inventory["components"].keys())
    scanned_hosts = scan_findings["scanned_hosts"]
    
    metrics["missing"] = [
        {"id": comp_id, "description": inventory["components"][comp_id]["description"]}
        for comp_id in inventory_ids if comp_id not in scanned_hosts
    ]
    
    metrics["unauthorized"] = [
        host for host in scanned_hosts if host not in inventory_ids
    ]
    
    # Calculate port discrepancies
    for host, ports in scan_findings["ports"].items():
        if host in inventory["authorized_ports"]:
            unauthorized_ports = ports - inventory["authorized_ports"][host]
            if unauthorized_ports:
                metrics["port_discrepancies"].append({
                    "host": host,
                    "unauthorized_ports": list(unauthorized_ports)
                })
    
    # Calculate risk density
    for host, findings in scan_findings["components"].items():
        metrics["risk_density"][host] = len(findings)
    
    # Calculate service distribution
    metrics["service_distribution"] = {
        host: list(services) for host, services in scan_findings["services"].items()
    }
    
    # Calculate port exposure
    metrics["port_exposure"] = {
        host: len(ports) for host, ports in scan_findings["ports"].items()
    }
    
    return metrics

def calculate_risk_score(metrics: Dict[str, Any]) -> Tuple[str, str]:
    """Calculate overall risk score based on multiple factors"""
    concerns = []
    
    # Check component coverage
    if metrics['coverage']['percentage'] < 90:
        concerns.append("Low scan coverage")
    
    # Check unauthorized components
    if len(metrics['unauthorized']) > 0:
        concerns.append("Unauthorized components detected")
    
    # Check critical findings
    if metrics['severity_counts'][3] > 0:
        concerns.append("Critical findings present")
    
    # Check late POA&Ms
    if len(metrics['port_discrepancies']) > 3:
        concerns.append("Multiple port discrepancies")
        
    # Determine score
    if len(concerns) == 0:
        return "Satisfactory", "No major concerns identified"
    elif len(concerns) <= 2:
        return "Minor Concern", f"Issues: {', '.join(concerns)}"
    else:
        return "Major Concern", f"Multiple issues: {', '.join(concerns)}"

def get_historical_data() -> Dict[str, List[int]]:
    """
    TODO: Replace with actual historical data collection
    This should query a database or parse historical reports
    """
    return {
        "months": ["Sep", "Oct", "Nov", "Dec", "Jan", "Feb"],
        "missing": [5, 4, 3, 4, 3, 2],
        "unauthorized": [2, 2, 1, 3, 2, 2],
        "port_discrepancies": [8, 7, 6, 5, 4, 4],
        "unique_vulns": [65, 70, 68, 75, 72, 85]
    }

def calculate_baseline_and_threshold(history: List[int]) -> Tuple[float, float]:
    """Calculate 3-month baseline and 20% threshold"""
    recent_3_months = history[-4:-1]  # Exclude current month
    baseline = statistics.mean(recent_3_months)
    threshold = baseline * 1.2
    return baseline, threshold

def analyze_poams(poam_file: Dict[str, Any]) -> Dict[str, Any]:
    """Enhanced POA&M analysis including timing metrics"""
    poam_data = {
        "open_items": [],
        "late_items": [],
        "completion_times": [],
        "average_time": 0
    }
    
    try:
        poam_items = poam_file["plan-of-action-and-milestones"].get("poam-items", [])
        now = datetime.now()
        
        for item in poam_items:
            title = item.get("title", "")
            status = item.get("status", "open")
            
            if status == "open":
                poam_data["open_items"].append(title)
                
                # Check if POA&M is late
                if "deadline" in item:
                    deadline = datetime.fromisoformat(item["deadline"].replace('Z', '+00:00'))
                    if deadline < now:
                        days_late = (now - deadline).days
                        poam_data["late_items"].append({
                            "title": title,
                            "days_late": days_late
                        })
            
            # Calculate completion time for closed items
            elif status == "completed" and "created" in item and "completion-date" in item:
                start = datetime.fromisoformat(item["created"].replace('Z', '+00:00'))
                end = datetime.fromisoformat(item["completion-date"].replace('Z', '+00:00'))
                days_to_complete = (end - start).days
                poam_data["completion_times"].append(days_to_complete)
        
        # Calculate average remediation time
        if poam_data["completion_times"]:
            poam_data["average_time"] = sum(poam_data["completion_times"]) / len(poam_data["completion_times"])
            
    except Exception as e:
        logging.error(f"Error analyzing POA&Ms: {str(e)}")
        
    return poam_data

def generate_monthly_report(ssp_file: Dict[str, Any], scan_file_path: str, poam_file: Dict[str, Any]) -> None:
    """Generate enhanced monthly security report"""
    try:
        # Get template
        template_path = Path("docs/templates/monthly-report-template.md")
        if not template_path.exists():
            raise FileNotFoundError("Report template not found")
            
        template_content = template_path.read_text()
        
        # Get system information
        system_name = ssp_file["system-security-plan"]["metadata"].get("title", "Unknown System")
        system_id = ssp_file["system-security-plan"]["system-characteristics"]["system-ids"][0].get("id", "Unknown ID")
        system_desc = ssp_file["system-security-plan"]["system-characteristics"].get("description", "No description available")
        
        # Analyze current state
        inventory = analyze_inventory_components(ssp_file)
        scan_findings = analyze_scan_findings(scan_file_path)
        metrics = calculate_metrics(inventory, scan_findings)
        poam_metrics = analyze_poams(poam_file)
        
        # Get historical data
        history = get_historical_data()
        baseline, threshold = calculate_baseline_and_threshold(history["unique_vulns"])
        
        # Calculate risk score
        risk_score, risk_reason = calculate_risk_score(metrics)
        
        # Prepare report sections
        replacements = {
            "[System Name]": system_name,
            "[System ID]": system_id,
            "[System-Description]": system_desc,
            "[Risk-Score]": f"{risk_score} - {risk_reason}",
            
            "[Coverage Percentage]": f"{metrics['coverage']['percentage']:.1f}",
            "[Total Components]": str(metrics['coverage']['total_components']),
            "[Scanned Components]": str(metrics['coverage']['scanned_components']),
            
            "[Month-Labels]": str(history["months"]),
            "[Missing-Trend]": str(history["missing"]),
            "[Unauthorized-Trend]": str(history["unauthorized"]),
            "[Port-Discrepancy-Trend]": str(history["port_discrepancies"]),
            
            "[Missing-Components]": "\n".join([
                f"- {item['description']} ({item['id']})" 
                for item in metrics['missing']
            ]) or "None",
            
            "[Unauthorized-Components]": "\n".join([
                f"- {component}" for component in metrics['unauthorized']
            ]) or "None",
            
            "[Port-Discrepancies]": "\n".join([
                f"- {item['host']}: {', '.join(map(str, item['unauthorized_ports']))}"
                for item in metrics['port_discrepancies']
            ]) or "None",
            
            "[Vulnerable-Components]": "\n".join([
                f"- {host}: {count} findings"
                for host, count in sorted(
                    metrics['risk_density'].items(), 
                    key=lambda x: x[1], 
                    reverse=True
                )[:5]
            ]),
            
            "[Risk-Density]": "\n".join([
                f"- {host}: {count} findings/component"
                for host, count in metrics['risk_density'].items()
            ]),
            
            "[Service-Distribution]": "\n".join([
                f"- {host}: {', '.join(services)}"
                for host, services in metrics['service_distribution'].items()
            ]),
            
            "[Port-Exposure]": "\n".join([
                f"- {host}: {count} open ports"
                for host, count in metrics['port_exposure'].items()
            ]),
            
            "[Critical-Count]": str(metrics['severity_counts'][3]),
            "[High-Count]": str(metrics['severity_counts'][2]),
            "[Medium-Count]": str(metrics['severity_counts'][1]),
            "[Low-Count]": str(metrics['severity_counts'][0]),
            
            "[Vulnerability-Counts]": str(history["unique_vulns"]),
            "[Baseline]": str([baseline] * len(history["months"])),
            "[Threshold]": str([threshold] * len(history["months"])),
            
            "[KEV-Findings]": "\n".join([
                f"- {item['finding']} on {item['host']}"
                for item in scan_findings['kev_findings']
            ]) or "None found",
            
            "[Open-POAMs]": str(len(poam_metrics["open_items"])),
            "[Late-POAMs]": str(len(poam_metrics["late_items"])),
            "[Avg-Remediation-Time]": f"{poam_metrics['average_time']:.1f}",
            
            "[Late-POAMs-List]": "\n".join([
                f"- {item['title']} ({item['days_late']} days late)"
                for item in poam_metrics["late_items"]
            ]) or "No late POA&Ms",
            
            "[Date]": datetime.now().strftime("%B %d, %Y"),
        }
        
        # Generate report content
        report_content = template_content
        for placeholder, content in replacements.items():
            report_content = report_content.replace(placeholder, str(content))
        
        # Save report
        output_path = Path("reports") / f"monthly_report_{datetime.now().strftime('%Y%m')}.md"
        output_path.parent.mkdir(exist_ok=True)
        output_path.write_text(report_content)
        
        print(f"Monthly report generated: {output_path}")
        
    except Exception as e:
        logging.error(f"Error generating monthly report: {str(e)}")
        raise