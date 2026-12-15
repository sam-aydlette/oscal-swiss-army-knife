# [System Name] Security Report
System ID: [System ID]

**Risk Score: [Risk-Score]**

## Overview
[System-Description]

## Component Coverage Analysis

### Current Inventory Status
- Scan Coverage: [Coverage Percentage]%
- Scannable Components in Inventory: [Total Components]
- Components Found in Scan: [Scanned Components]
- Hosts in Scan: [Scanned Hosts]

### Missing Components
Scannable components in inventory but not found in scan:
[Missing-Components]

### Not Scannable
Inventory entries not expected in a scan (software entries with no network identifier, or marked as not scanned):
[Not-Scannable]

### Unauthorized Components
Hosts found in scan but not in inventory:
[Unauthorized-Components]

### Port Discrepancies
Components with open ports that the inventory does not list:
[Port-Discrepancies]

## Component Risk Analysis

### Most Vulnerable Components
Hosts ranked by number of findings:
[Vulnerable-Components]

### Service Distribution
Services running per host:
[Service-Distribution]

### Port Exposure
Open ports per host:
[Port-Exposure]

## Vulnerability Analysis

Severity is each finding's scanner rating; where the scanner gave none, its CVSS v3 score, then its CVSS v2 score, then its risk factor.

### Current Finding Distribution
```mermaid
pie title Current Finding Distribution
    "Critical" : [Critical-Count]
    "High" : [High-Count]
    "Medium" : [Medium-Count]
    "Low" : [Low-Count]
```

### CISA KEV Findings
Known Exploitable Vulnerabilities found:
[KEV-Findings]

## POA&M Analysis

An item is late when today is past its deadline. The deadline is the one recorded on its risk; if there is none, it is the detection date plus the days allowed for its risk level.

### Current POA&M Status
- Open Items: [Open-POAMs]
- Late Items: [Late-POAMs]
- Open with an Approved Deviation: [Deviation-POAMs]

### Late POA&Ms
[Late-POAMs-List]

### Open POA&Ms by Age
[Open-POAMs-List]

### Approved Deviations
[Deviation-POAMs-List]

---
Report generated: [Date]
Report version: 1.1
