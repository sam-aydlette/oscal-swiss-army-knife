"""The sample sets in docs/templates/fedramp do what their README says."""
import json
import re
from pathlib import Path

import pytest

import main
from core.ver import Document, combine

SAMPLES = Path(__file__).resolve().parent.parent / "docs" / "templates" / "fedramp"
KINDS = ("vdt", "avi", "mrh")
MATCHING = {
    "class-a-sourdough": ["DOUGH-2"],
    "class-b-pigeon-post": [],
    "class-c-not-a-spreadsheet": ["DNAS-104", "DNAS-101", "DNAS-042", "DNAS-102", "DNAS-007", "DNAS-105"],
    "class-c-null-island": [],
    "class-d-schrodingers-backup": ["CAT-9", "CAT-8", "CAT-1"],
}


def load(folder, name):
    return json.loads((SAMPLES / folder / f"{name}.json").read_text(encoding="utf-8"))


def run(capsys, command, folder, *options):
    code = main.main([command, *(str(SAMPLES / folder / f"{kind}.json") for kind in KINDS), *options])
    return code, capsys.readouterr().out


def service_class(folder):
    return load(folder, "overview")["serviceIdentification"]["certificationClass"]


def test_every_folder_is_covered_and_complete():
    folders = {path.name for path in SAMPLES.iterdir() if path.is_dir()}
    assert folders == set(MATCHING) | {"mismatch-two-truths", "invalid-murphys-lawn"}
    for folder in folders:
        assert {path.stem for path in (SAMPLES / folder).iterdir()} == {*KINDS, "overview", "sdr"}


@pytest.mark.parametrize("folder", MATCHING)
def test_matching_set(folder, capsys):
    assert service_class(folder).lower() == folder.split("-")[1]
    assert run(capsys, "check", folder)[0] == 0
    code, out = run(capsys, "explain", folder, "--class", service_class(folder))
    assert code == 0
    assert "WARNING" not in out and "Differences" not in out
    first = out.split("Look at first")[1].split("\nOther ")[0].split("\nClosed")[0]
    assert re.findall(r"^  ([A-Z]+-\d+): ", first, re.M) == MATCHING[folder]


@pytest.mark.parametrize("folder", MATCHING)
def test_matching_set_agrees_with_its_decision_record(folder):
    assert len({load(folder, name)["certificationPackageOverviewUri"] for name in (*KINDS, "sdr")}) == 1
    documents = [Document(kind, kind, load(folder, kind)) for kind in KINDS]
    ids = {record.id for record in combine(documents).current}
    prefix = load(folder, "overview")["serviceIdentification"]["serviceAcronym"]
    prefix = {"LAAS": "DOUGH"}.get(prefix, prefix)
    mentioned = set(re.findall(rf"{prefix}-\d+", json.dumps(load(folder, "sdr"))))
    assert mentioned <= ids


def test_class_d_deadlines_show_the_time(capsys):
    out = run(capsys, "explain", "class-d-schrodingers-backup", "--class", "d")[1]
    assert "by 2026-12-15 22:00 UTC: 4 hours left" in out
    assert "by 2026-12-15 12:00 UTC: 6 hours late" in out
    assert "by 2026-12-16 11:00 UTC: 17 hours left" in out  # detected at 16:30 in a +05:30 timezone


def test_same_files_under_another_class(capsys):
    assert "8 days late" in run(capsys, "explain", "class-c-not-a-spreadsheet", "--class", "c")[1]
    out = run(capsys, "explain", "class-c-not-a-spreadsheet", "--class", "b")[1]
    assert "DNAS-102" not in out.split("Other open vulnerabilities")[0]


def test_mismatch_set(capsys):
    assert run(capsys, "check", "mismatch-two-truths")[0] == 0
    code, out = run(capsys, "explain", "mismatch-two-truths", "--class", "c")
    assert code == 0 and "WARNING: these files point to different packages" in out
    differences = out.split("Differences between the files\n")[1].split("\n\n")[0]
    assert sorted(line.split(":")[0].strip() for line in differences.splitlines()) == [
        "TTL-2", "TTL-3", "TTL-4", "TTL-5", "TTL-6"]


def test_invalid_set(capsys):
    code, out = run(capsys, "check", "invalid-murphys-lawn")
    assert code == 1
    assert re.findall(r", (\d+) problems?$", out, re.M) == ["10", "1", "2"]
    code, out = run(capsys, "explain", "invalid-murphys-lawn")
    assert code == 1 and "Run check" in out
