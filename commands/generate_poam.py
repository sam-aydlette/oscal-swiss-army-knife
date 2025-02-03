import xml.etree.ElementTree as ET
from datetime import datetime, timedelta
import logging
from typing import Dict, Any, List, Optional
from collections import defaultdict
import uuid

class Finding:
    """Represents a security finding from a scan"""
    
    def __init__(self, host: str, severity: int, plugin_id: str, name: str,
                 port: Optional[str] = None, protocol: Optional[str] = None,
                 description: str = "", solution: str = "", risk_factor: str = ""):
        self.host = host
        self.severity = severity
        self.plugin_id = plugin_id
        self.name = name
        self.port = port
        self.protocol = protocol
        self.description = description
        self.solution = solution
        self.risk_factor = risk_factor
        
    @property
    def risk_level(self) -> str:
        """Convert numerical severity to risk level string"""
        risk_levels = {3: "high", 2: "moderate", 1: "low"}
        return risk_levels.get(self.severity, "low")
        
    def __str__(self) -> str:
        return f"{self.name} ({self.risk_level} risk) on {self.host}"

class POAMItem:
    """Represents a POA&M item"""
    
    def __init__(self, title: str, description: str, risk_level: str,
                 source_plugin_id: Optional[str] = None):
        self.uuid = str(uuid.uuid4())
        self.title = title
        self.description = description
        self.risk_level = risk_level
        self.source_plugin_id = source_plugin_id
        self.status = "open"
        self.created_date = datetime.now()
        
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
        self.existing_items = self._get_existing_items()
        
    def _get_existing_items(self) -> List[Dict[str, Any]]:
        """Get existing POA&M items from OSCAL file"""
        return self.oscal_file.get("plan-of-action-and-milestones", {}).get("poam-items", [])
        
    def _parse_scan_findings(self) -> None:
        """Parse findings from scan file"""
        try:
            tree = ET.parse(self.scan_file)
            root = tree.getroot()
            
            for host in root.findall(".//ReportHost"):
                hostname = host.get("name")
                
                for item in host.findall("ReportItem"):
                    severity = int(item.get("severity", "0"))
                    
                    # Only process items with severity > 0
                    if severity > 0:
                        finding = Finding(
                            host=hostname,
                            severity=severity,
                            plugin_id=item.get("pluginID"),
                            name=item.get("pluginName"),
                            port=item.get("port"),
                            protocol=item.get("protocol"),
                            description=item.find("description").text if item.find("description") is not None else "",
                            solution=item.find("solution").text if item.find("solution") is not None else "",
                            risk_factor=item.find("risk_factor").text if item.find("risk_factor") is not None else ""
                        )
                        self.findings.append(finding)
                        
        except ET.ParseError as e:
            logging.error(f"Failed to parse scan file: {str(e)}")
            raise
        except Exception as e:
            logging.error(f"Error processing scan file: {str(e)}")
            raise
            
    def _calculate_deadline(self, risk_level: str) -> datetime:
        """Calculate remediation deadline based on risk level"""
        delays = {
            "high": timedelta(days=30),
            "moderate": timedelta(days=90),
            "low": timedelta(days=180)
        }
        return datetime.now() + delays.get(risk_level, timedelta(days=180))
        
    def _create_poam_item(self, finding: Finding) -> POAMItem:
        """Create a POA&M item from a finding"""
        item = POAMItem(
            title=f"Remediate {finding.name} on {finding.host}",
            description=finding.description,
            risk_level=finding.risk_level,
            source_plugin_id=finding.plugin_id
        )
        
        item.set_remediation(
            description=finding.solution,
            deadline=self._calculate_deadline(finding.risk_level)
        )
        
        return item
        
    def generate(self) -> None:
        """Generate POA&M items from findings"""
        try:
            # Parse findings
            self._parse_scan_findings()
            
            # Track existing plugin IDs to avoid duplicates
            existing_plugins = {
                item.get("source-plugin-id") 
                for item in self.existing_items 
                if "source-plugin-id" in item
            }
            
            # Generate new items
            new_items = []
            for finding in self.findings:
                if finding.plugin_id not in existing_plugins:
                    poam_item = self._create_poam_item(finding)
                    new_items.append(poam_item)
            
            # Print summary
            print(f"\nPOA&M Generation Summary")
            print("-" * 50)
            print(f"Findings Analyzed: {len(self.findings)}")
            print(f"New Items Generated: {len(new_items)}")
            
            # Print new items
            if new_items:
                print("\nNew POA&M Items:")
                for item in new_items:
                    print(f"\nTitle: {item.title}")
                    print(f"Risk Level: {item.risk_level.upper()}")
                    print(f"Remediation Deadline: {item.remediation['deadline']}")
            else:
                print("\nNo new POA&M items to generate.")
                
        except Exception as e:
            logging.error(f"Error generating POA&M: {str(e)}")
            raise

def generate_poam(oscal_file: Dict[str, Any], scan_file: str) -> None:
    """Main function to generate POA&M from scan findings"""
    generator = POAMGenerator(oscal_file, scan_file)
    generator.generate()