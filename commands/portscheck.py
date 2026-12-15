from collections import defaultdict

from core.utils import SEVERITY_LABELS, describe_severity, parse_scan


def portscheck(scan_file_path: str) -> None:
    """
    Summarize open ports and security findings from a Nessus scan file.

    Args:
        scan_file_path: Path to the Nessus scan XML file
    """
    scan = parse_scan(scan_file_path)

    if scan["targets"]:
        print("\nConfigured Scan Targets:")
        for target in scan["targets"]:
            print(target)

    print("\nScanned Hosts Summary:")
    print("-" * 50)

    severity_counts = defaultdict(int)
    unique_findings = defaultdict(set)  # Plugin IDs by severity
    fips_findings = []
    eol_findings = []

    for host in scan["hosts"]:
        print(f"\nHost: {host['name']}")
        if host["ip"]:
            print(f"IP Address: {host['ip']}")
        if host["os"]:
            print(f"Operating System: {host['os']}")

        # Group findings by port and protocol (port 0 is used for host-level findings)
        ports = defaultdict(list)
        for finding in host["findings"]:
            if finding["port"] != "0":
                ports[(finding["port"], finding["protocol"])].append(finding)

            if finding["severity"] > 0:
                severity_counts[finding["severity"]] += 1
                unique_findings[finding["severity"]].add(finding["plugin_id"])

                if "FIPS" in finding["name"]:
                    fips_findings.append(finding)
                if any(term in finding["name"] for term in ["EOL", "End of Life", "end-of-life"]):
                    eol_findings.append(finding)

        if not ports:
            print("No open ports found in scan results")
            continue

        print("Open Ports:")
        for (port, protocol), findings in sorted(ports.items(), key=_port_order):
            print(f"  Port {port}/{protocol}:")
            for service in sorted({f["service"] for f in findings if f["service"]}):
                print(f"    Service: {service}")
            for finding in findings:
                if finding["severity"] > 0:
                    print(f"    Finding: {finding['name']} (Severity: {describe_severity(finding)})")

    print("\nFinding Severity Statistics:")
    print("-" * 50)
    for severity in sorted(severity_counts, reverse=True):
        print(f"{SEVERITY_LABELS.get(severity, severity)} Severity Findings:")
        print(f"  Total Findings: {severity_counts[severity]}")
        print(f"  Unique Findings: {len(unique_findings[severity])}")

    _print_findings("FIPS 140-2 Related Findings:", fips_findings)
    _print_findings("End of Life Component Findings:", eol_findings)


def _port_order(entry):
    (port, protocol), _ = entry
    return (int(port) if port.isdigit() else 0, protocol)


def _print_findings(title, findings) -> None:
    if not findings:
        return
    print(f"\n{title}")
    print("-" * 50)
    for finding in findings:
        print(f"Host: {finding['host']}")
        print(f"Finding: {finding['name']}")
        print(f"Severity: {describe_severity(finding)}")
        print()
