"""FedRAMP vulnerability files (VDT, AVI, MRH) and the rules they are read against.

Rule text and numbers come from the FedRAMP Consolidated Rules for 2026, release
2026.11.02.01 (https://github.com/FedRAMP/rules). They are defined only here.
"""
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from core.json_schema import SCHEMA_DATE, parse_date_time, validate

RULES_RELEASE = "2026.11.02.01"

KINDS = {
    "vdt": ("Vulnerability Detail Report", f"fedramp-vulnerability-detail-report-schema-{SCHEMA_DATE}.json"),
    "avi": ("Accepted Vulnerability Info", f"fedramp-accepted-vulnerability-info-schema-{SCHEMA_DATE}.json"),
    "mrh": ("Historical Activity", f"fedramp-historical-ver-activity-schema-{SCHEMA_DATE}.json"),
}

CLASSES = ("a", "b", "c", "d")

# VER-TFR-EVU: days from detection to evaluation
EVALUATE_DAYS = {"a": 14, "b": 7, "c": 5, "d": 2}

# VDR-TFR-PVR: days from evaluation to reduce the impact, by class and current N-rating, for
# (internet-reachable and likely exploitable, likely exploitable only, not likely exploitable).
# N0 and N1 have no timeframe. Class A and Class B are the same.
_A_B = {2: (96, 160, 192), 3: (32, 64, 192), 4: (8, 32, 64), 5: (4, 8, 32)}
REDUCE_DAYS = {
    "a": _A_B,
    "b": _A_B,
    "c": {2: (48, 128, 192), 3: (16, 32, 128), 4: (4, 8, 64), 5: (2, 4, 16)},
    "d": {2: (24, 96, 192), 3: (8, 16, 64), 4: (2, 8, 32), 5: (0.5, 1, 8)},
}

# VER-TFR-MAV: an unresolved vulnerability must be categorized as accepted after this long
ACCEPT_AFTER_DAYS = 192

# VER-TFR-MRH: days between history updates. Class A and B are "every month", read here as 31 days.
HISTORY_DAYS = {"a": 31, "b": 31, "c": 14, "d": 7}

# Whether a provider MAY or SHOULD treat these as a reportable incident
INCIDENT_FORCE = {
    "VER-TFR-IRI": {"a": "MAY", "b": "MAY", "c": "SHOULD", "d": "SHOULD"},
    "VER-TFR-NRI": {"a": "MAY", "b": "MAY", "c": "MAY", "d": "SHOULD"},
}

# VER-EVA-EPA, shortened
IMPACT = {
    0: "extremely unlikely to affect agencies",
    1: "minimal effect on one or more agencies",
    2: "narrow effect on one or more agencies",
    3: "disruptive to one agency",
    4: "debilitating to one agency, or disruptive to several",
    5: "debilitating to more than one agency",
}

# Dispositions that end a vulnerability. "Partially Mitigated" doesn't: FedRAMP defines it as
# still detected, with the risk of exploitation still present.
CLOSED = {"Remediated", "Fully Mitigated", "False Positive"}

# Fields the rules ask for "if applicable" but the schema leaves optional
EXPECTED_FIELDS = {
    "evaluationCompletedAt": "evaluation date",
    "isInternetReachable": "internet reachability",
    "isLikelyExploitable": "exploitability",
    "currentRating": "N-rating",
}


@dataclass
class Document:
    """One loaded VDT, AVI or MRH file"""
    kind: str
    path: str
    data: Dict[str, Any]

    @property
    def label(self) -> str:
        return self.kind.upper()

    @property
    def as_of(self) -> datetime:
        """The moment the file describes"""
        if self.kind == "mrh":
            return parse_date_time(self.data["generatedAt"])
        return parse_date_time(self.data["reportPeriod"]["to"])

    def records(self) -> List["Vulnerability"]:
        active = self.data.get({"vdt": "vulnerabilities", "mrh": "activeVulnerabilities"}.get(self.kind), [])
        accepted = self.data.get("acceptedVulnerabilities", []) if self.kind != "vdt" else []
        return ([Vulnerability(item, self.label) for item in active]
                + [Vulnerability(item["vulnerabilityDetail"], self.label, True, item["acceptanceRationale"])
                   for item in accepted])


@dataclass
class Vulnerability:
    """One vulnerability as one file describes it"""
    detail: Dict[str, Any]
    source: str
    accepted: bool = False
    rationale: Optional[str] = None

    @property
    def id(self) -> str:
        return self.detail["providerTrackingId"]

    @property
    def rating(self) -> Optional[int]:
        value = self.detail.get("currentRating")
        return None if value is None else int(value)

    @property
    def disposition(self) -> Optional[str]:
        return self.detail.get("finalDisposition")

    @property
    def state(self) -> str:
        if self.disposition in CLOSED:
            return "closed"
        return "accepted" if self.accepted else "open"

    @property
    def detected(self) -> datetime:
        return parse_date_time(self.detail["detection"]["detectedAt"])

    @property
    def evaluated(self) -> Optional[datetime]:
        value = self.detail.get("evaluationCompletedAt")
        return parse_date_time(value) if value else None

    @property
    def reductions(self) -> List[Tuple[datetime, int]]:
        return sorted((parse_date_time(event["reducedAt"]), int(event["rating"]))
                      for event in self.detail.get("painReductionEvents", []))

    @property
    def projected(self) -> Optional[Tuple[datetime, int]]:
        value = self.detail.get("projectedNextReduction")
        return (parse_date_time(value["estimatedAt"]), int(value["targetRating"])) if value else None

    @property
    def marked_overdue(self) -> bool:
        return self.detail.get("overdueStatus", {}).get("isOverdue", False)

    def missing_fields(self) -> List[str]:
        return [label for name, label in EXPECTED_FIELDS.items() if name not in self.detail]

    def incident_rule(self) -> Optional[str]:
        """The rule, if any, under which this may be a reportable incident"""
        if self.state != "open" or self.rating is None or not self.detail.get("isLikelyExploitable"):
            return None
        reachable = self.detail.get("isInternetReachable")
        if reachable and self.rating > 3:
            return "VER-TFR-IRI"
        if reachable is False and self.rating == 5:
            return "VER-TFR-NRI"
        return None

    def deadline(self, service_class: Optional[str]) -> Optional[Tuple[datetime, str, str]]:
        """(due, what is due, rule) for an open vulnerability, or None when no timeframe applies or
        the file doesn't hold enough to work one out"""
        if self.state != "open" or service_class is None:
            return None
        if self.evaluated is None:
            return (self.detected + timedelta(days=EVALUATE_DAYS[service_class]), "evaluation", "VER-TFR-EVU")
        limits = REDUCE_DAYS[service_class].get(self.rating)
        exploitable = self.detail.get("isLikelyExploitable")
        reachable = self.detail.get("isInternetReachable")
        if limits is None or exploitable is None or (exploitable and reachable is None):
            return None
        days = limits[2] if not exploitable else limits[0] if reachable else limits[1]
        return self.evaluated + timedelta(days=days), "reduction", "VDR-TFR-PVR"

    def is_late(self, as_of: datetime, service_class: Optional[str]) -> bool:
        due = self.deadline(service_class)
        return due is not None and as_of > due[0]

    def past_acceptance_limit(self, as_of: datetime) -> bool:
        return (self.state == "open" and self.evaluated is not None
                and as_of > self.evaluated + timedelta(days=ACCEPT_AFTER_DAYS))


@dataclass
class Picture:
    """The files read together"""
    as_of: datetime
    current: List[Vulnerability]
    conflicts: List[str] = field(default_factory=list)
    no_recent_activity: List[str] = field(default_factory=list)


def identify(data: Any) -> Optional[str]:
    """Tell which of the three files this is from its top-level fields"""
    if not isinstance(data, dict):
        return None
    if "activeVulnerabilities" in data or "generatedAt" in data:
        return "mrh"
    if "vulnerabilities" in data:
        return "vdt"
    if "acceptedVulnerabilities" in data:
        return "avi"
    return None


def problems(document: Document) -> List[Tuple[str, str]]:
    return validate(document.data, KINDS[document.kind][1])


def _difference(report: Vulnerability, history: Vulnerability) -> List[str]:
    found = []
    if report.accepted != history.accepted:
        names = {True: "accepted", False: "not accepted"}
        found.append(f"{names[report.accepted]} in {report.source}, {names[history.accepted]} in MRH")
    if report.rating != history.rating:
        names = [("no rating" if v.rating is None else f"N{v.rating}") for v in (report, history)]
        found.append(f"{names[0]} in {report.source}, {names[1]} in MRH")
    if report.disposition != history.disposition:
        names = [(v.disposition or "still active") for v in (report, history)]
        found.append(f"{names[0]} in {report.source}, {names[1]} in MRH")
    return found


def combine(documents: List[Document]) -> Picture:
    """Join the files on tracking ID. The most recent file wins; on a tie, the history does."""
    ordered = sorted(documents, key=lambda doc: (doc.as_of, doc.kind == "mrh"))
    current: Dict[str, Vulnerability] = {}
    by_source: Dict[str, Dict[str, Vulnerability]] = {}
    conflicts: List[str] = []

    for document in ordered:
        seen = by_source.setdefault(document.label, {})
        for record in document.records():
            if record.id in seen:
                conflicts.append(f"{record.id}: listed more than once in {document.label}")
            seen[record.id] = record
            current[record.id] = record

    for tracking_id in by_source.get("VDT", {}):
        if tracking_id in by_source.get("AVI", {}):
            conflicts.append(f"{tracking_id}: in both VDT (not accepted) and AVI (accepted)")

    no_activity: List[str] = []
    history = by_source.get("MRH")
    reports = [doc for doc in ordered if doc.kind != "mrh"]
    if history is not None and reports:
        history_date = next(doc.as_of for doc in ordered if doc.kind == "mrh")
        reported = {record_id: record for doc in reports for record_id, record in by_source[doc.label].items()}
        for tracking_id, record in reported.items():
            if tracking_id not in history:
                if record.detected <= history_date:  # an older history can't list a newer detection
                    conflicts.append(f"{tracking_id}: in {record.source} but missing from MRH")
            else:
                conflicts += [f"{tracking_id}: {text}" for text in _difference(record, history[tracking_id])]
        # Only meaningful when the report that should have listed it was given
        given = {doc.kind for doc in reports}
        no_activity = [record.id for record in history.values()
                       if record.state != "closed" and record.id not in reported
                       and ("avi" if record.accepted else "vdt") in given]

    return Picture(ordered[-1].as_of, list(current.values()), conflicts, no_activity)
