from datetime import datetime, timedelta, timezone
from typing import List, Optional

from core import utils
from core.json_schema import parse_date_time
from core.ver import (ACCEPT_AFTER_DAYS, HISTORY_DAYS, IMPACT, INCIDENT_FORCE, RULES_RELEASE, Document,
                      Picture, Vulnerability, combine, problems)


def day(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d")


def _deadline(when: datetime, as_of: datetime) -> str:
    """A date, with the time as well when it is less than a day away or past"""
    if abs(when - as_of) < timedelta(days=1):
        return when.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    return day(when)


def span(delta: timedelta) -> str:
    hours = abs(delta).total_seconds() / 3600
    amount, unit = (int(hours // 24), "day") if hours >= 24 else (int(hours), "hour")
    return f"{amount} {unit}{'' if amount == 1 else 's'}"


def _rating(record: Vulnerability) -> str:
    return "no rating" if record.rating is None else f"N{record.rating}"


def _traits(record: Vulnerability) -> str:
    words = [_rating(record)]
    for name, yes, no in (("isInternetReachable", "internet-reachable", "not internet-reachable"),
                          ("isLikelyExploitable", "likely exploitable", "not likely exploitable")):
        if name in record.detail:
            words.append(yes if record.detail[name] else no)
    return ", ".join(words)


def _needs_attention(record: Vulnerability, as_of: datetime, service_class: Optional[str]) -> bool:
    """What VER-AGM-RVR tells agencies to review (overdue, or accepted above N2), plus possible
    incidents and anything open past the point where it must be categorized as accepted"""
    if record.state == "accepted":
        return record.rating is None or record.rating > 2
    return record.state == "open" and (
        record.marked_overdue or record.is_late(as_of, service_class)
        or record.incident_rule() is not None or record.past_acceptance_limit(as_of))


def _describe(record: Vulnerability, as_of: datetime, service_class: Optional[str]) -> None:
    detail = record.detail
    print(f"\n  {record.id}: {_traits(record)}")
    print(f"    {detail['vulnerabilityDescription']}")
    if record.rating is not None:
        print(f"    Impact: {IMPACT[record.rating]}")
    if detail.get("potentialAgencyImpact"):
        print(f"    Provider on impact: {detail['potentialAgencyImpact']}")
    evaluated = f"evaluated {day(record.evaluated)}" if record.evaluated else "no evaluation date"
    print(f"    Detected {day(record.detected)} by {detail['detection']['detectionSource']}, {evaluated}")
    if record.reductions:
        print("    Reduced: " + ", ".join(f"to N{rating} on {day(when)}" for when, rating in record.reductions))
    if record.accepted:
        print(f"    Why accepted: {record.rationale}")
    if record.state == "open":
        _describe_timing(record, as_of, service_class)
    if detail.get("supplementaryRiskInformation"):
        print(f"    Provider adds: {detail['supplementaryRiskInformation']}")


def _describe_timing(record: Vulnerability, as_of: datetime, service_class: Optional[str]) -> None:
    due = record.deadline(service_class)
    if due:
        when, what, rule = due
        position = f"{span(as_of - when)} late" if as_of > when else f"{span(when - as_of)} left"
        print(f"    Recommended {what} by {_deadline(when, as_of)}: {position} ({rule})")
    if record.marked_overdue:
        print(f"    Provider marks it overdue: {record.detail['overdueStatus']['explanation']}")
    elif record.is_late(as_of, service_class):
        print("    Provider does not mark it overdue")
    if record.projected:
        when, rating = record.projected
        note = ""
        if when < as_of:
            note = ", a date that has passed"
        elif due and due[1] == "reduction" and when > due[0] >= as_of:
            note = ", after the recommended date"
        print(f"    Next step planned: N{rating} by {_deadline(when, as_of)}{note}")
    elif record.disposition is None:
        print("    Next step planned: none given")
    if record.disposition:
        print(f"    Provider's final disposition is {record.disposition}, so some risk remains")
    rule = record.incident_rule()
    if rule:
        force = f"Class {service_class.upper()} providers {INCIDENT_FORCE[rule][service_class]}" \
            if service_class else "Depending on class, providers MAY or SHOULD"
        print(f"    {force} treat this as a reportable incident ({rule})")
    if record.past_acceptance_limit(as_of):
        print(f"    Open more than {ACCEPT_AFTER_DAYS} days after evaluation, so it MUST be categorized "
              "as accepted (VER-TFR-MAV)")


def _print_heading(documents: List[Document], picture: Picture, service_class: Optional[str]) -> None:
    for document in documents:
        if document.kind == "mrh":
            age = utils.now() - document.as_of
            print(f"MRH: history generated {day(document.as_of)}, {span(age)} ago")
            if service_class and age > timedelta(days=HISTORY_DAYS[service_class]):
                force = "MAY" if service_class == "a" else "SHOULD"
                print(f"     Class {service_class.upper()} history {force} be updated at least every "
                      f"{HISTORY_DAYS[service_class]} days (VER-TFR-MRH)")
        else:
            start = parse_date_time(document.data["reportPeriod"]["from"])
            print(f"{document.label}: report for {day(start)} to {day(document.as_of)}")
    packages = sorted({document.data["certificationPackageOverviewUri"] for document in documents})
    print("Package: " + ", ".join(packages))
    if len(packages) > 1:
        print("WARNING: these files point to different packages and may describe different services")
    print(f"Deadlines are judged as of {day(picture.as_of)}, the date of the newest file.")
    if service_class is None:
        print("No --class given, so FedRAMP's recommended dates are left out.")


def _print_changes(documents: List[Document], picture: Picture) -> None:
    """What happened in the period the VDT and AVI cover"""
    reports = [document.data["reportPeriod"] for document in documents if document.kind != "mrh"]
    if not reports:
        return
    start = min(parse_date_time(period["from"]) for period in reports)
    end = max(parse_date_time(period["to"]) for period in reports)
    lines = []
    for record in picture.current:
        if start <= record.detected <= end:
            lines.append(f"{record.id}: detected {day(record.detected)}")
        lines += [f"{record.id}: reduced to N{rating} on {day(when)}"
                  for when, rating in record.reductions if start <= when <= end]
    _print_lines(f"Changed from {day(start)} to {day(end)}", lines)


def _print_lines(title: str, lines: List[str]) -> None:
    if lines:
        print(f"\n{title}")
        for line in lines:
            print(f"  {line}")


def explain(documents: List[Document], service_class: Optional[str] = None) -> int:
    """Say in plain words what the files show when read together"""
    for document in documents:
        found = problems(document)
        if found:
            path, message = found[0]
            raise ValueError(f"{document.path} doesn't match the {document.label} schema "
                             f"({path or '/'}: {message}). Run check to see every problem.")

    picture = combine(documents)
    as_of = picture.as_of
    _print_heading(documents, picture, service_class)

    records = sorted(picture.current, key=lambda r: (-1 if r.rating is None else r.rating), reverse=True)
    groups = {state: [r for r in records if r.state == state] for state in ("open", "accepted", "closed")}
    print()
    for state, members in groups.items():
        ratings = {}
        for record in members:
            ratings[_rating(record)] = ratings.get(_rating(record), 0) + 1
        counts = ", ".join(f"{count} {name}" for name, count in ratings.items())
        print(f"{state.capitalize()}: {len(members)}" + (f" ({counts})" if counts and state != "closed" else ""))

    attention = [r for r in records if _needs_attention(r, as_of, service_class)]
    print("\nLook at first")
    if not attention:
        print("  Nothing overdue, no accepted vulnerability above N2 and no possible incident.")
    for record in attention:
        _describe(record, as_of, service_class)

    for state, title in (("open", "Other open vulnerabilities"), ("accepted", "Other accepted vulnerabilities")):
        rest = [record for record in groups[state] if record not in attention]
        if rest:
            print(f"\n{title}")
            for record in rest:
                _describe(record, as_of, service_class)

    _print_lines("Closed", [f"{r.id}: {r.disposition}. {r.detail['vulnerabilityDescription']}"
                            for r in groups["closed"]])
    _print_changes(documents, picture)
    _print_lines("In the history but with no activity in the report", picture.no_recent_activity)
    _print_lines("Differences between the files", picture.conflicts)
    _print_lines("Missing details the rules ask for (VER-RPT-VDT, VER-RPT-AVI)",
                 [f"{r.id}: {', '.join(r.missing_fields())}"
                  for r in records if r.state != "closed" and r.missing_fields()])
    print(f"\nRules: FedRAMP Consolidated Rules for 2026, release {RULES_RELEASE}.")
    return 0
