from datetime import datetime, timezone

import pytest

from core import utils

SCAN = "tests/fixtures/scan_2013_windows.xml"


def test_severity_labels_cover_nessus_range():
    assert [utils.severity_label(n) for n in range(5)] == ["Info", "Low", "Medium", "High", "Critical"]


def test_critical_is_never_low():
    assert utils.risk_level(4) == "critical"
    assert utils.remediation_days("critical") < utils.remediation_days("high")


def test_remediation_days():
    assert utils.remediation_days("high") == 30
    assert utils.remediation_days("moderate") == utils.remediation_days("Medium") == 90
    assert utils.remediation_days("low") == 180
    assert utils.remediation_days(None) is None


def rated(scanner=None, cvss3=None, cvss2=None, risk_factor=None):
    ratings = utils.severity_ratings(scanner, cvss3, cvss2, risk_factor)
    return {"severity": ratings[0]["severity"] if ratings else 0, "ratings": ratings}


def test_severity_precedence():
    # Scanner rating > CVSS v3 > CVSS v2 > anything else
    assert rated("1", "9.8", "10.0", "Critical")["severity"] == 1
    assert rated(None, "9.8", "5.0", "Low")["severity"] == 4
    assert rated(None, None, "5.0", "Low")["severity"] == 2
    assert rated(None, None, None, "High")["severity"] == 3
    assert rated()["severity"] == 0
    # A scanner rating of 0 is still the scanner's rating
    assert rated("0", "9.8")["severity"] == 0
    # An unreadable scanner rating falls through to CVSS v3
    assert rated("", "7.5")["severity"] == 3


def test_cvss_bands():
    assert [utils.cvss3_severity(s) for s in (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10)] == [0, 1, 1, 2, 2, 3, 3, 4, 4]
    assert [utils.cvss2_severity(s) for s in (0, 3.9, 4.0, 6.9, 7.0, 9.9, 10)] == [0, 1, 2, 2, 3, 3, 4]


def test_describe_severity_shows_disagreement():
    assert utils.describe_severity(rated("2", None, "5.0", "Medium")) == "Medium"
    assert utils.describe_severity(rated("3", None, "2.6", "Low")) == (
        "High (scanner; CVSS v2 2.6 Low, risk factor Low)")
    assert utils.describe_severity(rated("3", "7.5", "5.0", "Medium")) == (
        "High (scanner; CVSS v3 7.5 High, CVSS v2 5.0 Medium, risk factor Medium)")
    # No scanner rating: the source in use is always named
    assert utils.describe_severity(rated(None, "7.5", "7.8", "High")) == "High (CVSS v3 7.5)"
    assert utils.describe_severity(rated(None, "7.5", "5.0")) == "High (CVSS v3 7.5; CVSS v2 5.0 Medium)"


def test_parse_datetime_handles_z_and_naive():
    assert utils.parse_datetime("2026-01-01T00:00:00Z") == datetime(2026, 1, 1, tzinfo=timezone.utc)
    assert utils.parse_datetime("2026-01-01T00:00:00") == datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_parse_scan_example():
    scan = utils.parse_scan(SCAN)
    assert "QA3app09" in scan["targets"]
    host = scan["hosts"][0]
    assert host["name"] == "qa3app09"
    assert {"qa3app09", "10.31.112.29"} <= host["identifiers"]
    assert host["scanned"] == datetime(2013, 7, 1, 11, 40, 48, tzinfo=timezone.utc)
    assert sorted(f["severity"] for f in host["findings"]) == [0, 0, 2, 2, 2, 2, 3, 3]


def test_parse_scan_rejects_bad_xml(tmp_path):
    bad = tmp_path / "bad.xml"
    bad.write_text("<a><b></a>")
    with pytest.raises(Exception):
        utils.parse_scan(str(bad))


def test_inventory_identifiers():
    item = {
        "uuid": "ABC-1",
        "props": [
            {"name": "asset-id", "value": "Web01"},
            {"name": "ipv4-address", "value": "10.0.0.5"},
            {"name": "uri", "value": "https://Web01.example.com/app"},
            {"name": "asset-type", "value": "appliance"},
        ],
    }
    assert utils.inventory_identifiers(item) == {
        "abc-1", "web01", "10.0.0.5", "https://web01.example.com/app", "web01.example.com",
    }


def test_is_scannable():
    software = {"props": [{"name": "software-name", "value": "PostgreSQL"}]}
    hosted = {"props": [{"name": "software-name", "value": "x"}, {"name": "ipv4-address", "value": "10.0.0.5"}]}
    opted_out = {"props": [{"name": "ipv4-address", "value": "10.0.0.5"}, {"name": "is-scanned", "value": "no"}]}
    assert not utils.is_scannable(software)
    assert utils.is_scannable(hosted)
    assert utils.is_scannable({"uuid": "only-a-uuid"})
    assert not utils.is_scannable(opted_out)
