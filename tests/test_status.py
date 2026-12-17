import json
import re
from pathlib import Path

import pytest

import main

SAMPLES = Path(__file__).resolve().parent.parent / "docs" / "templates" / "fedramp"


def run(capsys, folder, *options, kinds=("vdt", "avi", "mrh"), root=SAMPLES):
    code = main.main(["status", *(str(root / folder / f"{kind}.json") for kind in kinds), *options])
    out = capsys.readouterr().out
    found = {name: light for light, name in re.findall(r"^(OK|LOOK|SKIP) +(\w+) ", out, re.M)}
    return code, found, out


def lights(format, matching, deadlines, risk, details):
    return {"Format": format, "Matching": matching, "Deadlines": deadlines, "Risk": risk, "Details": details}


@pytest.mark.parametrize("folder, service_class, expected", [
    ("class-a-sourdough", "a", lights("OK", "OK", "LOOK", "OK", "OK")),
    ("class-b-pigeon-post", "b", lights("OK", "OK", "OK", "OK", "OK")),
    ("class-c-not-a-spreadsheet", "c", lights("OK", "OK", "LOOK", "LOOK", "OK")),
    ("class-c-null-island", "c", lights("OK", "OK", "OK", "OK", "OK")),
    ("class-d-schrodingers-backup", "d", lights("OK", "OK", "LOOK", "LOOK", "OK")),
    ("mismatch-two-truths", "c", lights("OK", "LOOK", "LOOK", "OK", "OK")),
    ("invalid-murphys-lawn", "b", lights("LOOK", "SKIP", "SKIP", "SKIP", "SKIP")),
])
def test_samples(folder, service_class, expected, capsys):
    code, found, out = run(capsys, folder, "--class", service_class)
    assert found == expected
    clear = set(expected.values()) == {"OK"}
    assert code == (0 if clear else 1)
    assert ("All clear." in out) == clear


def test_each_late_item_is_counted_once(capsys):
    out = run(capsys, "class-c-not-a-spreadsheet", "--class", "c")[2]
    deadlines = out.split("Deadlines")[1].split("Risk")[0]
    assert "1 marked overdue by the provider: DNAS-101" in deadlines
    assert "3 late but not marked overdue: DNAS-102, DNAS-007, DNAS-105" in deadlines
    assert deadlines.count("DNAS-102") == 1


def test_no_green_light_without_class_or_all_files(capsys):
    code, found, out = run(capsys, "class-b-pigeon-post")
    assert code == 1 and found["Deadlines"] == "SKIP" and "not everything was checked" in out
    code, found, out = run(capsys, "class-b-pigeon-post", "--class", "b", kinds=("vdt", "avi"))
    assert code == 1 and found["Matching"] == "SKIP" and "without MRH" in out


def test_missing_rating_is_not_a_green_light(tmp_path, capsys):
    for kind in ("vdt", "avi", "mrh"):
        data = json.loads((SAMPLES / "class-b-pigeon-post" / f"{kind}.json").read_text(encoding="utf-8"))
        for record in data.get("vulnerabilities", []) + data.get("activeVulnerabilities", []):
            if record["providerTrackingId"] == "COO-1150":
                del record["currentRating"]
        (tmp_path / f"{kind}.json").write_text(json.dumps(data))
    code, found, out = run(capsys, ".", "--class", "b", root=tmp_path)
    assert code == 1 and found["Details"] == "LOOK" and "COO-1150" in out


def test_options_can_go_anywhere(capsys):
    files = [str(SAMPLES / "class-b-pigeon-post" / f"{kind}.json") for kind in ("vdt", "avi", "mrh")]
    for args in (["status", "--class", "b", *files], ["--class", "b", "status", *files],
                 ["status", files[0], "--class", "b", *files[1:]]):
        assert main.main(args) == 0


def test_readme_example_is_real_output(capsys):
    readme = (SAMPLES.parents[2] / "README.md").read_text(encoding="utf-8")
    out = run(capsys, "class-c-not-a-spreadsheet", "--class", "c")[2]
    assert out.split("\nNote:")[0].strip() in readme
