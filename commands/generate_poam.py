import logging
import uuid
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

from core.utils import describe_severity, now, parse_scan, remediation_days, risk_level


class Finding:
    """Represents a security finding from a scan"""

    def __init__(self, host: str, severity: int, plugin_id: str, name: str,
                 detected: datetime, port: Optional[str] = None,
                 protocol: Optional[str] = None, description: str = "",
                 solution: str = "", severity_text: str = ""):
        self.host = host
        self.severity = severity
        self.plugin_id = plugin_id
        self.name = name
        self.detected = detected
        self.port = port
        self.protocol = protocol
        self.description = description
        self.solution = solution
        self.severity_text = severity_text

    @property
    def risk_level(self) -> str:
        """Risk level from the scanner's severity number"""
        return risk_level(self.severity)

    def __str__(self) -> str:
        return f"{self.name} ({self.risk_level} risk) on {self.host}"


class POAMItem:
    """Represents a POA&M item"""

    def __init__(self, title: str, description: str, risk_level: str,
                 detected: datetime, source_plugin_id: Optional[str] = None,
                 severity_text: str = ""):
        self.uuid = str(uuid.uuid4())
        self.title = title
        self.description = description
        self.risk_level = risk_level
        self.detected = detected
        self.source_plugin_id = source_plugin_id
        self.severity_text = severity_text
        self.status = "open"

    def set_remediation(self, description: str, deadline: datetime) -> None:
        """Set remediation details for the POA&M item"""
        self.remediation = {
            "description": description,
            "deadline": deadline.isoformat()
        }

    def to_dict(self) -> Dict[str, Any]:
        """Convert POA&M item to dictionary format"""
        return {
            "uuid": self.uuid,
            "title": self.title,
            "description": self.description,
            "status": self.status,
            "risk-level": self.risk_level,
            "detected": self.detected.isoformat(),
            "source-plugin-id": self.source_plugin_id,
            "remediation": getattr(self, 'remediation', {})
        }

    def __str__(self) -> str:
        return f"{self.title} ({self.risk_level} risk)"


class POAMGenerator:
    """Handles generation of POA&M items from security scan findings"""

    def __init__(self, oscal_file: Dict[str, Any], scan_file: str):
        self.oscal_file = oscal_file
        self.scan_file = scan_file
        self.findings: List[Finding] = []
        self.new_items: List[POAMItem] = []
        self.existing_items = self._get_existing_items()

    def _get_existing_items(self) -> List[Dict[str, Any]]:
        """Get existing POA&M items from OSCAL file"""
        return self.oscal_file.get("plan-of-action-and-milestones", {}).get("poam-items", [])

    def _parse_scan_findings(self) -> None:
        """Parse findings from scan file, one per plugin per host"""
        seen = set()
        for host in parse_scan(self.scan_file)["hosts"]:
            # The finding was detected when the host was scanned
            detected = host["scanned"] or now()

            for item in host["findings"]:
                key = (host["name"], item["plugin_id"])
                if item["severity"] > 0 and key not in seen:
                    seen.add(key)
                    self.findings.append(Finding(
                        host=host["name"],
                        severity=item["severity"],
                        plugin_id=item["plugin_id"],
                        name=item["name"],
                        detected=detected,
                        port=item["port"],
                        protocol=item["protocol"],
                        description=item["description"],
                        solution=item["solution"],
                        severity_text=describe_severity(item),
                    ))

    def _calculate_deadline(self, finding: Finding) -> datetime:
        """Remediation deadline, counted from the detection date"""
        return finding.detected + timedelta(days=remediation_days(finding.risk_level))

    def _create_poam_item(self, finding: Finding) -> POAMItem:
        """Create a POA&M item from a finding"""
        item = POAMItem(
            title=f"Remediate {finding.name} on {finding.host}",
            description=finding.description,
            risk_level=finding.risk_level,
            detected=finding.detected,
            source_plugin_id=finding.plugin_id,
            severity_text=finding.severity_text,
        )

        item.set_remediation(
            description=finding.solution,
            deadline=self._calculate_deadline(finding)
        )

        return item

    def generate(self) -> None:
        """Generate POA&M items from findings"""
        try:
            self._parse_scan_findings()

            # Track existing plugin IDs to avoid duplicates
            existing_plugins = {
                item.get("source-plugin-id")
                for item in self.existing_items
                if "source-plugin-id" in item
            }

            self.new_items = [
                self._create_poam_item(finding)
                for finding in self.findings
                if finding.plugin_id not in existing_plugins
            ]

            print("\nPOA&M Generation Summary")
            print("-" * 50)
            print(f"Findings Analyzed: {len(self.findings)}")
            print(f"New Items Generated: {len(self.new_items)}")

            if self.new_items:
                print("\nNew POA&M Items:")
                for item in self.new_items:
                    print(f"\nTitle: {item.title}")
                    print(f"Risk Level: {item.risk_level.upper()}")
                    print(f"Scanner Severity: {item.severity_text}")
                    print(f"Detected: {item.detected.date().isoformat()}")
                    print(f"Remediation Deadline: {item.remediation['deadline'][:10]}")
            else:
                print("\nNo new POA&M items to generate.")

        except Exception as e:
            logging.error(f"Error generating POA&M: {str(e)}")
            raise


def generate_poam(oscal_file: Dict[str, Any], scan_file: str) -> None:
    """Main function to generate POA&M from scan findings"""
    generator = POAMGenerator(oscal_file, scan_file)
    generator.generate()
