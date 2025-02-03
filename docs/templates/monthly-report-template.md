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
    title "Inventory Issues - 6 Month Trend"
    x-axis [Month-Labels]
    y-axis "Count" 0 --> 20
    bar [Missing-Trend] "Missing Components"
    bar [Unauthorized-Trend] "Unauthorized Components"
    bar [Port-Discrepancy-Trend] "Port Discrepancies"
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
pie
    title "Current Finding Distribution"
    "Critical" : [Critical-Count]
    "High" : [High-Count]
    "Medium" : [Medium-Count]
    "Low" : [Low-Count]
```

### 6-Month Vulnerability Trending
```mermaid
xychart-beta
    title "Unique Vulnerabilities - 6 Month Trend"
    x-axis [Month-Labels]
    y-axis "Count" 0 --> 100
    bar [Vulnerability-Counts] "Unique Findings"
    line [Baseline] "3-Month Baseline"
    line [Threshold] "Threshold (+20%)"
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