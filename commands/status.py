"""The short answer: are these files in order, and if not, what needs a look?"""
import os
import sys
from datetime import timedelta
from typing import Callable, List, Optional, Tuple

from commands.explain import day, span
from core import utils
from core.ver import ACCEPT_AFTER_DAYS, HISTORY_DAYS, KINDS, Document, Picture, Vulnerability, combine, problems

OK, LOOK, SKIP = "OK", "LOOK", "SKIP"
COLORS = {OK: "32", LOOK: "31", SKIP: "33"}
IDS_SHOWN = 5

# A result and the lines that explain it
Result = Tuple[str, List[str]]


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _listed(records: List[Vulnerability], text: str) -> List[str]:
    """One line naming the records, highest N-rating first, or nothing when there are none"""
    if not records:
        return []
    records = sorted(records, key=lambda record: -1 if record.rating is None else record.rating, reverse=True)
    names = ", ".join(record.id for record in records[:IDS_SHOWN])
    more = f" and {len(records) - IDS_SHOWN} more" if len(records) > IDS_SHOWN else ""
    return [f"{len(records)} {text}: {names}{more}"]


def _format(documents: List[Document]) -> Result:
    found = [(document, len(problems(document))) for document in documents]
    broken = [f"{document.path}: {_count(number, 'problem')}" for document, number in found if number]
    if broken:
        return LOOK, broken + ["Run check for the details"]
    return OK, [f"{', '.join(document.label for document in documents)} follow FedRAMP's schemas"
                if len(documents) > 1 else f"{documents[0].label} follows FedRAMP's schema"]


def _matching(documents: List[Document], picture: Picture) -> Result:
    lines = []
    if len({document.data["certificationPackageOverviewUri"] for document in documents}) > 1:
        lines.append("The files point to different packages")
    if picture.conflicts:
        ids = list(dict.fromkeys(text.split(": ")[0] for text in picture.conflicts))
        more = f" and {len(ids) - IDS_SHOWN} more" if len(ids) > IDS_SHOWN else ""
        lines.append(f"{_count(len(picture.conflicts), 'difference')}: {', '.join(ids[:IDS_SHOWN])}{more}")
    missing = [kind.upper() for kind in KINDS if kind not in {document.kind for document in documents}]
    if missing:
        lines.append(f"Not fully checked without {' and '.join(missing)}")
        return (LOOK if len(lines) > 1 else SKIP), lines
    return (LOOK, lines) if lines else (OK, ["The files agree with each other"])


def _deadlines(picture: Picture, service_class: Optional[str]) -> Result:
    as_of = picture.as_of
    waiting = [record for record in picture.current if record.state == "open"]

    def take(test: Callable[[Vulnerability], bool]) -> List[Vulnerability]:
        """Pull out the records that match, so that each is counted once"""
        matched = [record for record in waiting if test(record)]
        waiting[:] = [record for record in waiting if not test(record)]
        return matched

    def planned_too_late(record: Vulnerability) -> bool:
        due = record.deadline(service_class)
        return bool(due and due[1] == "reduction" and record.projected and record.projected[0] > due[0])

    lines = (_listed(take(lambda r: r.marked_overdue), "marked overdue by the provider")
             + _listed(take(lambda r: r.is_late(as_of, service_class)), "late but not marked overdue")
             + _listed(take(lambda r: r.projected is not None and r.projected[0] < as_of), "past the planned date")
             + _listed(take(planned_too_late), "planned for after the recommended date"))
    if service_class is None:
        return (LOOK if lines else SKIP), lines + ["Recommended dates not checked without --class"]
    return (LOOK, lines) if lines else (OK, ["Nothing is late"])


def _risk(picture: Picture) -> Result:
    records = picture.current
    lines = (_listed([r for r in records if r.incident_rule()], "may be reportable as incidents")
             + _listed([r for r in records if r.state == "accepted" and r.rating is not None and r.rating > 2],
                       "accepted above N2")
             + _listed([r for r in records if r.past_acceptance_limit(picture.as_of)],
                       f"open more than {ACCEPT_AFTER_DAYS} days, so must be marked accepted"))
    return (LOOK, lines) if lines else (OK, ["No possible incidents, and nothing accepted above N2"])


def _details(picture: Picture) -> Result:
    """Gaps that would hide a late or risky item. One still waiting for evaluation isn't a gap:
    its evaluation date is covered under deadlines."""
    gaps = [record for record in picture.current if record.state != "closed" and record.missing_fields()
            and (record.accepted or record.evaluated is not None)]
    lines = _listed(gaps, "missing details needed to judge them")
    return (LOOK, lines) if lines else (OK, ["Every evaluated vulnerability has its details"])


def _print_result(name: str, result: Result) -> None:
    light, lines = result
    label = f"{light:<4}"
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        label = f"\033[{COLORS[light]}m{label}\033[0m"
    print(f"{label}  {name:<10} {lines[0]}")
    for line in lines[1:]:
        print(f"{'':<17}{line}")


def status(documents: List[Document], service_class: Optional[str] = None) -> int:
    """Print one line per check. Returns 0 only when every check was made and passed."""
    formatted = _format(documents)
    results = {"Format": formatted}
    if formatted[0] == OK:
        picture = combine(documents)
        results.update({"Matching": _matching(documents, picture), "Deadlines": _deadlines(picture, service_class),
                        "Risk": _risk(picture), "Details": _details(picture)})
        print(documents[0].data["certificationPackageOverviewUri"])
        totals = [f"{sum(r.state == state for r in picture.current)} {state}" for state in ("open", "accepted", "closed")]
        print(f"As of {day(picture.as_of)}: {', '.join(totals)}\n")
    else:
        results.update({name: (SKIP, ["Needs files with the right format"])
                        for name in ("Matching", "Deadlines", "Risk", "Details")})

    for name, result in results.items():
        _print_result(name, result)

    lights = [light for light, _ in results.values()]
    if LOOK in lights:
        verdict = f"Needs a look: {', '.join(name.lower() for name, (light, _) in results.items() if light == LOOK)}."
        if formatted[0] == OK:
            verdict += " Run explain for the details."
    elif SKIP in lights:
        verdict = "No problems found, but not everything was checked."
    else:
        verdict = "All clear."
    print(f"\n{verdict}")

    history = next((document for document in documents if document.kind == "mrh"), None)
    if formatted[0] == OK and history and service_class:
        age = utils.now() - history.as_of
        if age > timedelta(days=HISTORY_DAYS[service_class]):
            print(f"Note: the history is {span(age)} old. Class {service_class.upper()} history is expected "
                  f"every {HISTORY_DAYS[service_class]} days.")
    return 0 if set(lights) == {OK} else 1
