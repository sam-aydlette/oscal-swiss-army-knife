import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

import main
from commands import monthly_report
from commands.generate_poam import POAMGenerator

TEMPLATES = Path(__file__).resolve().parent.parent / "docs" / "templates"
SSP = str(TEMPLATES / "ifa_ssp_example.json")
POAM = str(TEMPLATES / "ifa_poam_example.json")
SSP_2 = str(TEMPLATES / "ssp_example_2.json")  # a second system: one server known only by asset-id
EXAMPLE_SCAN = str(TEMPLATES / "scan_example.xml")
# A real Nessus export from 2013, for an unrelated system
SCAN = str(Path(__file__).resolve().parent / "fixtures" / "scan_2013_windows.xml")

CRITICAL_SCAN = """<NessusClientData_v2><Report name="r">
<ReportHost name="h1"><HostProperties>
<tag name="host-ip">10.0.0.1</tag><tag name="HOST_END">Mon Jun  1 10:00:00 2026</tag>
</HostProperties>
<ReportItem port="53" svc_name="dns" protocol="udp" severity="4" pluginID="111" pluginName="Critical RCE"/>
<ReportItem port="443" svc_name="www" protocol="tcp" severity="1" pluginID="222" pluginName="Low thing"/>
</ReportHost></Report></NessusClientData_v2>"""


@pytest.fixture
def critical_scan(tmp_path):
    path = tmp_path / "critical.xml"
    path.write_text(CRITICAL_SCAN)
    return str(path)


def load(path):
    with open(path) as handle:
        return json.load(handle)


# --- command line -----------------------------------------------------------

def test_available_commands():
    assert main.setup_registry().list_commands() == [
        "portscheck", "generate-poam", "monthly-report", "status", "check", "explain"]


def test_errors_return_exit_code_1(capsys):
    assert main.main(["portscheck", "missing.xml"]) == 1
    assert main.main(["generate-poam", "--poam", POAM]) == 1


def test_wrong_document_type_is_explained(capsys):
    assert main.main(["generate-poam", "--poam", SSP, "--scan", SCAN]) == 1
    assert "expects an OSCAL POA&M file" in capsys.readouterr().out


# --- portscheck -------------------------------------------------------------

def test_portscheck_example(capsys):
    assert main.main(["portscheck", SCAN]) == 0
    out = capsys.readouterr().out
    assert "Port 3389/tcp:" in out
    assert "High Severity Findings:\n  Total Findings: 2\n  Unique Findings: 1" in out
    assert "Medium Severity Findings:\n  Total Findings: 4" in out
    assert "High (scanner; CVSS v2 2.6 Low, risk factor Low)" in out


def test_portscheck_critical_and_protocols(capsys, critical_scan):
    assert main.main(["portscheck", critical_scan]) == 0
    out = capsys.readouterr().out
    assert "Port 53/udp:" in out and "Port 443/tcp:" in out
    assert "Critical RCE (Severity: Critical)" in out
    assert "Critical Severity Findings:\n  Total Findings: 1" in out


def test_portscheck_bad_scan_fails(tmp_path, capsys):
    bad = tmp_path / "bad.xml"
    bad.write_text("<a><b></a>")
    assert main.main(["portscheck", str(bad)]) == 1


# --- generate-poam ----------------------------------------------------------

def test_generate_poam_example(capsys):
    generator = POAMGenerator(load(POAM), SCAN)
    generator.generate()
    # Six findings in the scan, one of them reported twice on the same host
    assert len(generator.new_items) == 5
    fips = next(item for item in generator.new_items if "FIPS" in item.title)
    assert fips.risk_level == "high"
    # Detected on the scan date (2013-07-01), deadline 30 days later
    assert fips.remediation["deadline"].startswith("2013-07-31")


def test_generate_poam_critical(capsys, critical_scan):
    generator = POAMGenerator(load(POAM), critical_scan)
    generator.generate()
    levels = {item.title: item for item in generator.new_items}
    critical = levels["Remediate Critical RCE on h1"]
    assert critical.risk_level == "critical"
    assert critical.remediation["deadline"].startswith("2026-06-16")
    assert levels["Remediate Low thing on h1"].remediation["deadline"].startswith("2026-11-28")


# --- monthly-report ---------------------------------------------------------

def test_inventory_matches_by_any_identifier():
    ssp = load(SSP)
    items = ssp["system-security-plan"]["system-implementation"]["inventory-items"]
    # One appliance is the scanned host, known by its IP address
    appliance = next(i for i in items if any(p["name"] == "ipv4-address" for p in i["props"]))
    appliance["props"].append({"name": "ipv4-address", "value": "10.31.112.29"})

    inventory = monthly_report.analyze_inventory_components(ssp)
    metrics = monthly_report.calculate_metrics(inventory, monthly_report.analyze_scan_findings(SCAN))

    assert metrics["coverage"] == {
        "percentage": 50.0, "total_components": 2, "scanned_components": 1, "scanned_hosts": 2,
    }
    assert len(metrics["missing"]) == 1
    assert len(metrics["not_scannable"]) == 4
    assert metrics["unauthorized"] == ["qa3app02"]


def test_inventory_matches_when_uuid_is_hostname():
    ssp = load(SSP)
    items = ssp["system-security-plan"]["system-implementation"]["inventory-items"]
    items[0]["uuid"] = "QA3APP09"
    inventory = monthly_report.analyze_inventory_components(ssp)
    metrics = monthly_report.calculate_metrics(inventory, monthly_report.analyze_scan_findings(SCAN))
    assert metrics["unauthorized"] == ["qa3app02"]
    assert metrics["coverage"]["scanned_components"] == 1


def test_port_zero_is_not_an_open_port():
    hosts = {h["name"]: h for h in monthly_report.analyze_scan_findings(SCAN)["hosts"]}
    assert hosts["qa3app02"]["ports"] == set()
    assert hosts["qa3app09"]["ports"] == {"445", "3389"}


def test_poam_late_items_from_example():
    today = datetime(2026, 12, 15, tzinfo=timezone.utc)
    result = monthly_report.analyze_poams(load(POAM), today)

    assert len(result["open_items"]) == 2
    # The first item's risk has an approved deviation: open, but not late
    assert [i["title"] for i in result["deviation_items"]] == [
        "Update Django Framework Configuration to Disable Default Admin Panel"]
    late = result["late_items"]
    assert len(late) == 1
    assert late[0]["deadline"].date().isoformat() == "2023-06-23"
    assert late[0]["detected"].date().isoformat() == "2023-06-02"
    assert late[0]["days_late"] == (today - late[0]["deadline"]).days


def test_poam_deadline_derived_from_detection_date():
    poam = copy.deepcopy(load(POAM))
    risk = poam["plan-of-action-and-milestones"]["risks"][1]
    del risk["deadline"]  # impact is "high": 30 days from detection on 2023-06-02
    result = monthly_report.analyze_poams(poam, datetime(2026, 12, 15, tzinfo=timezone.utc))
    assert result["late_items"][0]["deadline"].date().isoformat() == "2023-07-02"


def test_poam_closed_items_are_left_out():
    poam = copy.deepcopy(load(POAM))
    poam["plan-of-action-and-milestones"]["risks"][1]["status"] = "closed"
    result = monthly_report.analyze_poams(poam, datetime(2026, 12, 15, tzinfo=timezone.utc))
    assert len(result["open_items"]) == 1
    assert result["late_items"] == []


def test_monthly_report_end_to_end(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)  # works from any directory
    assert main.main(["monthly-report", "--ssp", SSP, "--poam", POAM, "--scan", SCAN]) == 0
    report = next((tmp_path / "reports").glob("monthly_report_*.md")).read_text()

    assert '"Critical" : 0' in report and '"High" : 2' in report and '"Medium" : 4' in report
    assert "- Open Items: 2" in report and "- Late Items: 1" in report
    assert "6 Month Trend" not in report
    assert "[" not in report.replace("[System", "")  # every placeholder was filled


def test_monthly_report_fails_on_bad_scan(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    bad = tmp_path / "bad.xml"
    bad.write_text("<a><b></a>")
    assert main.main(["monthly-report", "--ssp", SSP, "--poam", POAM, "--scan", str(bad)]) == 1
    assert not (tmp_path / "reports").exists()


# --- the example files shipped in docs/templates ----------------------------

def test_example_scan_matches_example_ssp():
    inventory = monthly_report.analyze_inventory_components(load(SSP))
    scan = monthly_report.analyze_scan_findings(EXAMPLE_SCAN)
    metrics = monthly_report.calculate_metrics(inventory, scan)

    assert metrics["coverage"] == {
        "percentage": 50.0, "total_components": 2, "scanned_components": 1, "scanned_hosts": 2,
    }
    assert [item["uuid"] for item in metrics["missing"]] == ["d9550535-40b9-4d8b-861c-07aa8786bf43"]
    assert metrics["unauthorized"] == ["172.1.2.9"]
    assert dict(scan["severity_counts"]) == {1: 1, 2: 3, 3: 2, 4: 1}


def test_example_scan_through_each_command(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main.main(["portscheck", EXAMPLE_SCAN]) == 0
    out = capsys.readouterr().out
    assert "Critical Severity Findings:\n  Total Findings: 1" in out
    assert "High (scanner; CVSS v3 7.5 High, CVSS v2 5.0 Medium, risk factor Medium)" in out

    assert main.main(["generate-poam", "--poam", POAM, "--scan", EXAMPLE_SCAN]) == 0
    out = capsys.readouterr().out
    assert "Risk Level: CRITICAL" in out and "Remediation Deadline: 2026-12-16" in out

    assert main.main(["monthly-report", "--ssp", SSP, "--poam", POAM, "--scan", EXAMPLE_SCAN]) == 0
    report = next((tmp_path / "reports").glob("monthly_report_*.md")).read_text()
    assert "- Scan Coverage: 50.0%" in report and '"Critical" : 1' in report


def test_finding_without_scanner_rating_uses_cvss(tmp_path, capsys):
    scan = tmp_path / "no_rating.xml"
    scan.write_text("""<NessusClientData_v2><Report name="r"><ReportHost name="h1">
<ReportItem port="443" svc_name="www" protocol="tcp" pluginID="1" pluginName="No rating">
<cvss_base_score>5.0</cvss_base_score><cvss3_base_score>9.8</cvss3_base_score><risk_factor>Medium</risk_factor>
</ReportItem></ReportHost></Report></NessusClientData_v2>""")
    assert main.main(["portscheck", str(scan)]) == 0
    assert "Severity: Critical (CVSS v3 9.8; CVSS v2 5.0 Medium, risk factor Medium)" in capsys.readouterr().out


def test_kev_findings_by_element_or_name(tmp_path):
    scan = tmp_path / "kev.xml"
    scan.write_text("""<NessusClientData_v2><Report name="r"><ReportHost name="h1">
<ReportItem port="445" svc_name="cifs" protocol="tcp" severity="4" pluginID="1" pluginName="SMB RCE">
<cisa-known-exploited>2022/05/03</cisa-known-exploited></ReportItem>
<ReportItem port="80" svc_name="www" protocol="tcp" severity="3" pluginID="2" pluginName="Web flaw (CISA KEV)"/>
<ReportItem port="22" svc_name="ssh" protocol="tcp" severity="1" pluginID="3" pluginName="Not in the catalog"/>
</ReportHost></Report></NessusClientData_v2>""")
    assert monthly_report.analyze_scan_findings(str(scan))["kev_findings"] == [
        {"host": "h1", "finding": "SMB RCE", "added": "2022/05/03"},
        {"host": "h1", "finding": "Web flaw (CISA KEV)", "added": ""},
    ]


def test_nessus_file_extension_is_accepted(tmp_path, capsys):
    scan = tmp_path / "export.nessus"
    scan.write_text(CRITICAL_SCAN)
    assert main.main(["portscheck", str(scan)]) == 0
    assert main.main(["portscheck", POAM]) == 1  # a JSON file is still rejected


# --- a second SSP with a different shape ------------------------------------

def test_second_ssp_item_known_only_by_asset_id(tmp_path):
    inventory = monthly_report.analyze_inventory_components(load(SSP_2))
    assert [(item["scannable"], sorted(item["identifiers"])) for item in inventory] == [
        (True, ["asset-id-logging-server", "c9c32657-a0eb-4cf2-b5c1-20928983063c"]),
    ]

    # Not in the example scan: reported missing, and both scanned hosts are unauthorized
    metrics = monthly_report.calculate_metrics(inventory, monthly_report.analyze_scan_findings(EXAMPLE_SCAN))
    assert metrics["coverage"]["percentage"] == 0
    assert len(metrics["missing"]) == 1
    assert metrics["unauthorized"] == ["172.1.2.3", "172.1.2.9"]

    # Found when a scanned host carries its asset-id as its name
    scan = tmp_path / "logging.xml"
    scan.write_text("""<NessusClientData_v2><Report name="r">
<ReportHost name="ASSET-ID-LOGGING-SERVER"><HostProperties><tag name="host-ip">10.0.0.7</tag></HostProperties>
<ReportItem port="514" svc_name="syslog" protocol="udp" severity="0" pluginID="1" pluginName="Syslog"/>
</ReportHost></Report></NessusClientData_v2>""")
    metrics = monthly_report.calculate_metrics(inventory, monthly_report.analyze_scan_findings(str(scan)))
    assert metrics["coverage"]["percentage"] == 100
    assert metrics["missing"] == [] and metrics["unauthorized"] == []


def test_monthly_report_with_second_ssp(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert main.main(["monthly-report", "--ssp", SSP_2, "--poam", POAM, "--scan", EXAMPLE_SCAN]) == 0
    report = next((tmp_path / "reports").glob("monthly_report_*.md")).read_text()
    assert report.startswith("# Enterprise Logging and Auditing System Security Plan Security Report")
    assert "- The logging server. (c9c32657-a0eb-4cf2-b5c1-20928983063c)" in report
