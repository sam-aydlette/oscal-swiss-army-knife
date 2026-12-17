import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

import main
from core import json_schema, utils
from core.ver import KINDS, Document, Vulnerability, combine, problems

TEMPLATES = Path(__file__).resolve().parent.parent / "docs" / "templates"
PATHS = {kind: str(TEMPLATES / f"{kind}_example.json") for kind in KINDS}


@pytest.fixture
def files():
    return {kind: json.loads(Path(path).read_text()) for kind, path in PATHS.items()}


@pytest.fixture(autouse=True)
def fixed_today(monkeypatch):
    monkeypatch.setattr(utils, "now", lambda: datetime(2026, 12, 17, tzinfo=timezone.utc))


def save(tmp_path, data, name="file.json"):
    path = tmp_path / name
    path.write_text(json.dumps(data))
    return str(path)


def vulnerability(**fields):
    return Vulnerability({"providerTrackingId": "X", "vulnerabilityDescription": "d",
                          "detection": {"detectedAt": "2026-01-01T00:00:00Z", "detectionSource": "s"},
                          **fields}, "VDT")


def evaluated(rating, reachable, exploitable):
    return vulnerability(evaluationCompletedAt="2026-01-02T00:00:00Z", currentRating=rating,
                         isInternetReachable=reachable, isLikelyExploitable=exploitable)


def utc(*parts):
    return datetime(*parts, tzinfo=timezone.utc)


# --- check ------------------------------------------------------------------

def test_check_examples(capsys):
    assert main.main(["check", *PATHS.values()]) == 0
    assert capsys.readouterr().out.count(", valid") == 3


@pytest.mark.parametrize("change, path, message", [
    (lambda v: v.pop("vulnerabilityDescription"), "/vulnerabilityDescription", "missing"),
    (lambda v: v.update(currentRating=6), "/currentRating", "must be one of"),
    (lambda v: v.update(currentRating=True), "/currentRating", "must be integer"),
    (lambda v: v.update(evaluationCompletedAt="2026-11-05"), "/evaluationCompletedAt", "timezone"),
    (lambda v: v.update(finalDisposition="Fixed"), "/finalDisposition", "must be one of"),
    (lambda v: v.update(overdueStatus={"isOverdue": True}), "/overdueStatus/explanation", "missing"),
    (lambda v: v.update(overdueStatus={"isOverdue": True, "explanation": ""}), "/overdueStatus/explanation", "empty"),
])
def test_check_finds_problem(files, tmp_path, capsys, change, path, message):
    change(files["vdt"]["vulnerabilities"][0])
    assert main.main(["check", save(tmp_path, files["vdt"])]) == 1
    lines = [line for line in capsys.readouterr().out.splitlines() if line.startswith("  /")]
    assert len(lines) == 1
    assert lines[0].startswith(f"  /vulnerabilities/0{path}: ") and message in lines[0]


def test_check_allows_extra_fields_but_mentions_them(files, tmp_path, capsys):
    files["avi"]["preparedBy"] = "someone"
    assert main.main(["check", save(tmp_path, files["avi"])]) == 0
    assert "allowed: preparedBy" in capsys.readouterr().out


def test_unrecognised_file_is_explained(capsys):
    assert main.main(["check", str(TEMPLATES / "ifa_poam_example.json")]) == 1
    assert "not a FedRAMP VDT, AVI or MRH file" in capsys.readouterr().out
    assert main.main(["check"]) == 1


def test_unknown_schema_keyword_is_refused(monkeypatch):
    monkeypatch.setattr(json_schema, "load_schema", lambda name: {"type": "object", "minProperties": 1})
    with pytest.raises(ValueError, match="minProperties"):
        json_schema.validate({}, "new.json")


# --- timeframes -------------------------------------------------------------

@pytest.mark.parametrize("record, service_class, due", [
    (evaluated(5, True, True), "d", utc(2026, 1, 2, 12)),
    (evaluated(5, False, True), "d", utc(2026, 1, 3)),
    (evaluated(4, True, True), "c", utc(2026, 1, 6)),
    (evaluated(3, None, False), "b", utc(2026, 7, 13)),
    (vulnerability(), "c", utc(2026, 1, 6)),
])
def test_deadlines(record, service_class, due):
    assert record.deadline(service_class)[0] == due


def test_no_deadline_when_it_cannot_be_known():
    assert evaluated(4, True, True).deadline(None) is None
    assert evaluated(1, True, True).deadline("d") is None  # no timeframe for N0 and N1
    assert evaluated(4, None, True).deadline("d") is None


def test_incident_rules():
    assert evaluated(4, True, True).incident_rule() == "VER-TFR-IRI"
    assert evaluated(5, False, True).incident_rule() == "VER-TFR-NRI"
    assert evaluated(4, False, True).incident_rule() is None
    assert evaluated(5, True, False).incident_rule() is None


def test_acceptance_limit():
    record = evaluated(2, False, False)
    assert not record.past_acceptance_limit(utc(2026, 7, 13))
    assert record.past_acceptance_limit(utc(2026, 7, 14))


def test_partially_mitigated_is_still_open():
    assert vulnerability(finalDisposition="Partially Mitigated").state == "open"
    assert vulnerability(finalDisposition="Remediated").state == "closed"


# --- explain ----------------------------------------------------------------

def test_explain_examples_in_any_order(capsys):
    assert main.main(["explain", PATHS["mrh"], PATHS["avi"], PATHS["vdt"], "--class", "C"]) == 0
    out = capsys.readouterr().out
    first, rest = out.split("Other open vulnerabilities")
    assert "EX-101: N3" in first and "10 days late" in first
    assert "Why accepted: The queue is being replaced" in first
    assert "EX-102" in rest and "EX-102" not in first
    assert "EX-101: N4 in VDT, N3 in MRH" in rest
    assert "no activity in the report\n  EX-095\n" in rest
    assert "EX-104: evaluation date, internet reachability" in rest
    assert "at least every 14 days" in out


def test_explain_one_file_without_class(capsys):
    assert main.main(["explain", PATHS["vdt"]]) == 0
    out = capsys.readouterr().out
    assert "No --class given" in out and "Recommended" not in out
    assert "Provider marks it overdue" in out and "Differences" not in out


def test_explain_reports_late_item_the_provider_did_not_mark(files, tmp_path, capsys):
    del files["vdt"]["vulnerabilities"][0]["overdueStatus"]
    assert main.main(["explain", save(tmp_path, files["vdt"]), "--class", "c"]) == 0
    assert "Provider does not mark it overdue" in capsys.readouterr().out


def test_explain_refuses_invalid_and_repeated_files(files, tmp_path, capsys):
    files["vdt"]["vulnerabilities"][0]["currentRating"] = 9
    assert main.main(["explain", save(tmp_path, files["vdt"])]) == 1
    assert "Run check" in capsys.readouterr().out
    assert main.main(["explain", PATHS["vdt"], PATHS["vdt"]]) == 1


def test_combine_finds_missing_duplicate_and_contradictory_records(files):
    vdt, avi, mrh = (files[kind] for kind in ("vdt", "avi", "mrh"))
    vdt["vulnerabilities"].append(copy.deepcopy(avi["acceptedVulnerabilities"][0]["vulnerabilityDetail"]))
    mrh["activeVulnerabilities"] = [v for v in mrh["activeVulnerabilities"] if v["providerTrackingId"] != "EX-102"]
    mrh["activeVulnerabilities"].append(copy.deepcopy(mrh["activeVulnerabilities"][0]))
    documents = [Document(kind, kind, files[kind]) for kind in KINDS]
    assert not any(problems(document) for document in documents)
    conflicts = combine(documents).conflicts
    assert "EX-090: in both VDT (not accepted) and AVI (accepted)" in conflicts
    assert "EX-102: in VDT but missing from MRH" in conflicts
    assert "EX-101: listed more than once in MRH" in conflicts


def test_older_history_does_not_override_the_report(files):
    files["mrh"]["generatedAt"] = "2026-11-15T00:00:00Z"
    files["mrh"]["activeVulnerabilities"] = [
        v for v in files["mrh"]["activeVulnerabilities"] if v["providerTrackingId"] != "EX-104"]
    picture = combine([Document(kind, kind, files[kind]) for kind in KINDS])
    assert {v.id: v.rating for v in picture.current}["EX-101"] == 4
    assert not any("EX-104" in text for text in picture.conflicts)
