# [System Name] Security Report
System ID: [System ID]

**Risk Score: [Risk-Score]**

## Overview
[System-Description]

## Component Coverage Analysis

### Current Inventory Status
- Scan Coverage: [Coverage Percentage]%
- Total Components in Inventory: [Total Components]
- Components Scanned: [Scanned Components]

### 6-Month Inventory Trending
```mermaid
xychart-beta
title Inventory Issues - 6 Month Trend
x-axis ["Sep", "Oct", "Nov", "Dec", "Jan", "Feb"]
y-axis Count 0 --> 20
line "Missing Components" [5, 4, 3, 4, 3, 2]
line "Unauthorized Components" [2, 2, 1, 3, 2, 2]
line "Port Discrepancies" [8, 7, 6, 5, 4, 4]
```

### Missing Components
Components in inventory but not found in scan:
[Missing-Components]

### Unauthorized Components
Components found in scan but not in inventory:
[Unauthorized-Components]

### Port Discrepancies
Components with unauthorized open ports:
[Port-Discrepancies]

## Component Risk Analysis

### Most Vulnerable Components
Components ranked by number of findings:
[Vulnerable-Components]

### Risk Density
Findings per component:
[Risk-Density]

### Service Distribution
Services running per component:
[Service-Distribution]

### Port Exposure
Open ports per component:
[Port-Exposure]

## Vulnerability Analysis

### Current Finding Distribution
```mermaid
pie title Current Finding Distribution
    "Critical" : [Critical-Count]
    "High" : [High-Count]
    "Medium" : [Medium-Count]
    "Low" : [Low-Count]
```

### 6-Month Vulnerability Trending
```mermaid
xychart-beta
title Unique Vulnerabilities - 6 Month Trend
x-axis ["Sep", "Oct", "Nov", "Dec", "Jan", "Feb"] 
y-axis Count 0 --> 100
line "Unique Findings" [65, 70, 68, 75, 72, 85]
line "3-Month Baseline" [71, 71, 71, 71, 71, 71]
line "Threshold (+20%)" [85, 85, 85, 85, 85, 85]
```

### CISA KEV Findings
Known Exploitable Vulnerabilities found:
[KEV-Findings]

## POA&M Analysis

### Current POA&M Status
- Open Items: [Open-POAMs]
- Late Items: [Late-POAMs]
- Average Time to Remediation: [Avg-Remediation-Time] days

### Late POA&Ms
[Late-POAMs-List]

---
Report generated: [Date]
Report version: 1.0